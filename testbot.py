from cachetools import TTLCache
from contextlib import asynccontextmanager
from discord.ext import commands
from functools import wraps
from meshcore import MeshCore, EventType
from meshcoredecoder import MeshCoreDecoder
from meshcoredecoder.crypto import MeshCoreKeyStore
from meshcoredecoder.types.crypto import DecryptionOptions
from meshcoredecoder.types.enums import PayloadType, RouteType
from pprint import pformat
import aiohttp
import asyncio
import discord
import hashlib
import hmac
import json
import logging
import math
import os
import sys
import time


with open("testbot.json") as f:
    config = json.load(f)

# Configure logging based on config
logger = logging.getLogger()
logger.setLevel(logging.INFO)

# Remove any existing handlers
logger.handlers.clear()

formatter = logging.Formatter("%(asctime)s - %(levelname)s - %(message)s")

if config.get("log_to_stdout", True):
    stdout_handler = logging.StreamHandler(sys.stdout)
    stdout_handler.setFormatter(formatter)
    logger.addHandler(stdout_handler)

log_file = config.get("log_file")
if log_file:
    file_handler = logging.FileHandler(log_file)
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)

SERIAL_PORT = config.get("serial_port", "/dev/ttyACM0")
CHANNELS = set(config.get("channels"))
MAX_QUOTE_SIZE = int(config.get("max_quote_size", "18"))
WINDOW_SECONDS = int(config.get("window_seconds", "10"))
DISCORD_BOT_TOKEN = config.get("discord_bot_token")
MC_CHAN_TO_DISCORD_CHAN_ID = config.get("mc_chan_to_discord_chan_id", {})
ADD_CORESCOPE_LINK = config.get("add_corescope_link", False)
CORESCOPE_URL = config.get(
    "corescope_url", "https://analyzer.marwoj.net/#/map?packet={corescope_hash}"
)
REGIONS = config.get("regions", [])
RPT_NAMES_CACHE_FILE = config.get("rpt_names_cache_file", "rpt_names.json")
RPT_NAMES_REFRESH_HOURS = float(config.get("rpt_names_refresh_hours", "6"))
RPT_NAMES_API_URL = config.get(
    "rpt_names_api_url", "https://analyzer.marwoj.net/api/nodes"
)
RPT_NAMES_ROLES = config.get("rpt_names_roles", ["repeater", "room"])

key_store = MeshCoreKeyStore({"channel_secrets": config.get("channel_secrets", [])})
decryption_options = DecryptionOptions(key_store=key_store)


# global state
mesh = None
channels = {}
discord_bot = None
discord_ready = asyncio.Event()
companion_settings = {}
send_lock = asyncio.Lock()
rpt_names = None


def filter_events(CHANNELS, trigger=None):
    """
    Decorator that filters messages based on channel, sender, and trigger conditions.
    Only passes events that meet all criteria to the decorated function.
    """

    trigger = trigger or contains_test_trigger

    def decorator(func):
        @wraps(func)
        async def wrapper(event):
            payload = event.payload
            try:
                # Check channel
                chan_name = payload.get("chan_name")
                if chan_name not in CHANNELS:
                    return None

                # Decrypt and validate message
                message = decrypt_message(payload["payload"])
                if not message:
                    return None

                # Check sender is not a bot
                sender = message.get("sender")
                if is_bot_name(sender):
                    return None

                # Check for trigger word/phrase
                text = message.get("message")
                if not trigger(text):
                    return None

                # All conditions passed - execute the decorated function
                return await func(event)

            except Exception as e:
                logging.error(f"Error filtering message: {e}")
                return None

        return wrapper

    return decorator


def once_per_pkt_hash(ttl=20, maxsize=10000):
    seen = TTLCache(maxsize=maxsize, ttl=ttl)

    def decorator(func):
        @wraps(func)
        async def wrapper(event):
            pkt_hash = event.payload.get("pkt_hash")
            logging.info(f"pkt_hash: {pkt_hash}")

            if pkt_hash in seen:
                logging.info(f"Already processed package {pkt_hash}")
                return None

            seen[pkt_hash] = True
            return await func(event)

        return wrapper

    return decorator


def batch_by_pkt_hash(window_seconds=6, maxsize=10000):
    """
    Batches events by pkt_hash over a time window, then calls func with the list of events.
    Events with the same hash arriving after the window are ignored.
    """
    # Cache to track which hashes are currently being batched
    active_batches = TTLCache(maxsize=maxsize, ttl=window_seconds)
    # Store collected events per hash
    batches = {}

    def decorator(func):
        @wraps(func)
        async def wrapper(event):
            if not await func(event):
                return

            pkt_hash = event.payload.get("pkt_hash")

            if pkt_hash is None:
                return await func(event)

            # If hash already processed (expired from cache), ignore
            if pkt_hash not in active_batches and pkt_hash in batches:
                logging.info(f"Ignoring late package {pkt_hash}")
                return None

            # First event for this hash - start batching
            if pkt_hash not in batches:
                batches[pkt_hash] = [event]
                active_batches[pkt_hash] = True

                # Schedule batch processing after window_seconds
                asyncio.create_task(_process_batch_after_delay(pkt_hash))
                logging.info(f"Started batch for {pkt_hash}")
            else:
                # Add to existing batch
                batches[pkt_hash].append(event)
                logging.info(
                    f"Added to batch {pkt_hash} (total: {len(batches[pkt_hash])})"
                )

            return None

        async def _process_batch_after_delay(pkt_hash):
            await asyncio.sleep(window_seconds)
            if pkt_hash in batches:
                events_to_process = batches.pop(pkt_hash)
                await process_batch_events(events_to_process)

        return wrapper

    return decorator

def format_paths(events, path_hash_size):
    paths = []
    for n, event in enumerate(events, start=1):
        payload = event.payload
        path = payload.get("path")
        paths.append(f"path{n}={format_path(path, path_hash_size)}")
    return paths

def format_paths_compact(events, path_hash_size, min_common_hops=3):
    """
    Format paths using references to previously defined paths when this
    results in a shorter representation.

    A path can reference any previous path if:
    - they share at least `min_common_hops` consecutive hops from the beginning
    - the compact representation is shorter than the full representation

    Args:
        events: Iterable of events containing path information.
        path_hash_size: Hash size passed to format_path().
        min_common_hops: Minimum number of common hops required to use
                         a path reference. Defaults to 3.

    Returns:
        A list of compactly formatted path strings.
    """

    # First convert all paths to lists of formatted hop hashes.
    all_paths = []

    for event in events:
        payload = event.payload
        path = payload.get("path")

        formatted = format_path(path, path_hash_size)
        hops = formatted.split(",") if formatted else []

        all_paths.append(hops)

    result = []

    for i, current_path in enumerate(all_paths):
        path_number = i + 1

        # Full representation is always our fallback.
        full_path = ",".join(current_path)
        best = f"path{path_number}={full_path}"

        # Check all previously defined paths as possible references.
        for j in range(i):
            previous_path = all_paths[j]

            # Find the length of the common prefix.
            common = 0

            while (
                common < len(previous_path)
                and common < len(current_path)
                and previous_path[common] == current_path[common]
            ):
                common += 1

            # Only use a reference if enough hops are shared.
            if common < min_common_hops:
                continue

            # Everything after the common prefix is the suffix.
            suffix = current_path[common:]

            if suffix:
                candidate = (
                    f"path{path_number}=path{j + 1}+{','.join(suffix)}"
                )
            else:
                # The current path is identical to the previous one.
                candidate = f"path{path_number}=path{j + 1}"

            # Keep the compact representation only if it actually saves space.
            if len(candidate) < len(best):
                best = candidate

        result.append(best)

    return result

def prepare_response(events):
    payload = events[0].payload
    message = decrypt_message(payload["payload"])
    if not message:
        return
    sender = message.get("sender")
    text = message.get("message")
    path_hash_size = payload.get("path_hash_size", 1)

    paths = format_paths_compact(events, path_hash_size, min_common_hops=2)
    path_info = "; ".join(paths)
    response = format_batch_response(text, sender, path_hash_size, path_info)
    return response

@asynccontextmanager
async def with_region(region):
    if region:
        scope_res = await mesh.commands.set_flood_scope(f"#{region}")
        if scope_res.type == EventType.ERROR:
            logging.error(f"MC set scope error: {scope_res.payload}")
    try:
        yield
    finally:
        if region:
            reset_res = await mesh.commands.set_flood_scope("*")
            if reset_res.type == EventType.ERROR:
                logging.error(f"MC reset scope error: {reset_res.payload}")


async def send_chan_msg_sent(chan_idx: int, msg: str):
    """Send a channel message and wait until it has actually been transmitted.

    Unlike `MeshCore.send_chan_msg`, which returns on the device's immediate
    ``command_ok`` acknowledgement (message merely queued), this helper waits
    for the ``MSG_SENT`` event so the caller knows the message has left the
    radio. Returns the resulting ``Event`` (``MSG_SENT`` or ``ERROR``).
    """
    timestamp_bytes = int(time.time()).to_bytes(4, "little")
    data = b"\x03\x00" + chan_idx.to_bytes(1, "little") + timestamp_bytes + msg.encode("utf-8")
    return await mesh.commands.send(data, [EventType.MSG_SENT, EventType.ERROR])


async def send_mc_message(message, chan_name, region=None, split_at=" |;,+"):
    """Send a MeshCore message, splitting it into parts if needed.

    Each part is sent sequentially, waiting for the previous part to be
    actually transmitted before sending the next one, so parts do not go out
    back-to-back on the radio.
    """
    async with send_lock:
        async with with_region(region):
            parts = split_message(message, split_at=split_at)
            for msg in parts:
                result = await send_chan_msg_sent(channels[chan_name], msg)
                if result.type == EventType.ERROR:
                    logging.error(f"MC send error: {result.payload}")


async def send_response(response, chan_name, region=None, split_at=" |;,+"):
    logging.info(f"Reply: {response}")
    await send_mc_message(response, chan_name, region, split_at=split_at)

    # Send response to discord
    logging.info(f"send_response -> send_to_discord; {chan_name} {response}")
    bot_name = companion_settings.get("name")
    message = {"sender": bot_name,
               "message": response}
    result = await send_to_discord(chan_name, message)
    if result.type == EventType.ERROR:
        logging.error(f"Discord send error: {result.payload}")


async def process_batch_events(events):
    logging.info(f"process_batch_events:\n{pformat(events)}")
    if not events:
        return
    try:
        payload = events[0].payload
        chan_name = payload.get("chan_name")
        region = match_region(payload)
        response = prepare_response(events)
        await send_response(response, chan_name, region)
    except Exception as e:
        logging.error(f"Handler error: {e}")


async def process_path_event(event):
    logging.info(f"process_path_event:\n{pformat(event)}")
    try:
        payload = event.payload
        chan_name = payload.get("chan_name")
        region = match_region(payload)
        response = prepare_path_response([event])
        if response:
            await send_response(response, chan_name, region, split_at="\n")
    except Exception as e:
        logging.error(f"Path handler error: {e}")


def format_path_response(text, sender, hops):
    text = text.strip()
    if len(text) > MAX_QUOTE_SIZE:
        text = text[: MAX_QUOTE_SIZE - 3] + "..."
    return f"@[{sender}]re: {text} | hops: {hops}"


def prepare_path_response(events):
    payload = events[0].payload
    message = decrypt_message(payload["payload"])
    if not message:
        return None
    sender = message.get("sender")
    text = message.get("message")
    path = payload.get("path") or ""
    path_hash_size = payload.get("path_hash_size") or 1

    hops = payload.get("path_len")
    if hops is None:
        hops = len(path) // (path_hash_size * 2) if path else 0

    header = format_path_response(text, sender, hops)

    if not path:
        return header + "\ndirect"

    if path_hash_size < 2:
        return header + "\nwymagane co najmniej 2 bajty na ścieżkę"

    hop_prefixes = [
        path[i : i + path_hash_size * 2]
        for i in range(0, len(path), path_hash_size * 2)
    ]
    names = rpt_names.resolve_path(hop_prefixes) if rpt_names else [None] * len(hop_prefixes)
    lines = [f"{hop}: {name or 'unknown'}" for hop, name in zip(hop_prefixes, names)]
    return header + "\n" + "\n".join(lines)


def contains_test_trigger(text: str) -> bool:
    text = text.lower()
    return text.startswith("test")


def contains_path_trigger(text: str) -> bool:
    text = text.lower()
    return text.startswith("path")


def is_bot_name(name: str) -> bool:
    return "bot" in name.lower()


def format_path(path, path_hash_size=1):
    if not path:
        return "direct"

    if isinstance(path, list):
        return ",".join(str(x) for x in path)

    return ",".join(
        [
            path[i : i + path_hash_size * 2]
            for i in range(0, len(path), path_hash_size * 2)
        ]
    )


def decrypt_message(payload):
    encrypted_packet = MeshCoreDecoder.decode(payload, decryption_options)
    if (
        encrypted_packet.payload_type == PayloadType.GroupText
        and encrypted_packet.payload.get("decoded")
    ):
        text = encrypted_packet.payload["decoded"]
        return text.decrypted


def compute_content_hash(raw_hex):
    """Mirror CoreScope ComputeContentHash: SHA-256(payload-type nibble + payload).

    Skips header and path bytes so the hash identifies the same logical packet
    regardless of the route it took. TRACE packets include the path byte to
    match firmware behavior. Returns the first 16 hex chars of the SHA-256.
    """
    try:
        buf = bytes.fromhex(raw_hex)
    except ValueError:
        return raw_hex[:16] if len(raw_hex) >= 16 else raw_hex

    if len(buf) < 2:
        return raw_hex[:16] if len(raw_hex) >= 16 else raw_hex

    header_byte = buf[0]
    offset = 1

    if (header_byte & 0x03) in (RouteType.TransportFlood.value, RouteType.TransportDirect.value):
        offset += 4

    if offset >= len(buf):
        return raw_hex[:16] if len(raw_hex) >= 16 else raw_hex

    path_byte = buf[offset]
    offset += 1
    hash_size = ((path_byte >> 6) & 0x3) + 1
    hash_count = path_byte & 0x3F
    path_bytes = hash_size * hash_count

    payload_start = offset + path_bytes
    if payload_start > len(buf):
        return raw_hex[:16] if len(raw_hex) >= 16 else raw_hex

    payload = buf[payload_start:]

    payload_type = (header_byte >> 2) & 0x0F
    to_hash = bytes([payload_type])
    if payload_type == PayloadType.Trace.value:
        to_hash += bytes([path_byte, 0x00])
    to_hash += payload

    return hashlib.sha256(to_hash).hexdigest()[:16]


def compute_region_transport_code(region_name, payload_type, pkt_payload):
    region_key = hashlib.sha256(region_name.encode()).digest()[:16]
    return hmac.new(
        region_key, bytes([payload_type]) + pkt_payload, hashlib.sha256
    ).digest()[:2]


def match_region(payload):
    transport_code = payload.get("transport_code")
    payload_type = payload.get("payload_type")
    pkt_payload = payload.get("pkt_payload")
    if not transport_code or payload_type is None or pkt_payload is None:
        return None
    for name in REGIONS:
        if (
            compute_region_transport_code(name, payload_type, pkt_payload).hex()
            == transport_code[:4]
        ):
            return name.lstrip("#")
    return None


RPT_SOURCE_PRIORITY = {"advert": 0, "internet": 1, "cache": 2}


def haversine(lat1, lon1, lat2, lon2):
    """Great-circle distance in kilometres between two (lat, lon) points."""
    r = 6371.0
    phi1, phi2 = math.radians(lat1), math.radians(lat2)
    dphi = math.radians(lat2 - lat1)
    dlam = math.radians(lon2 - lon1)
    a = math.sin(dphi / 2) ** 2 + math.cos(phi1) * math.cos(phi2) * math.sin(
        dlam / 2
    ) ** 2
    return 2 * r * math.asin(math.sqrt(a))


class RptNames:
    """Index of repeater/room names keyed by public-key prefix.

    MeshCore path hops are the first ``path_hash_size`` bytes of a node's
    public key (hex). This index maps those short prefixes back to the
    human-readable node name, so a path can be rendered as repeater names.
    """

    def __init__(self, cache_path=None):
        self.cache_path = cache_path
        self._nodes = {}  # pubkey (lowercase hex) -> {"name", "source", "ts", "lat", "lon"}
        self._index = {}  # prefix hex (2/4/6 chars) -> [pubkey, ...]

    def add(self, public_key, name, source="unknown", ts=None, lat=None, lon=None):
        pk = (public_key or "").lower()
        if not pk or not name:
            return False
        name = str(name).strip()
        if not name:
            return False
        ts = float(ts) if ts is not None else time.time()
        existing = self._nodes.get(pk)
        if existing and not self._newer(existing, source, ts):
            return False
        self._nodes[pk] = {
            "name": name,
            "source": source,
            "ts": ts,
            "lat": lat,
            "lon": lon,
        }
        self._reindex(pk)
        return True

    def _newer(self, existing, source, ts):
        if ts > existing["ts"]:
            return True
        if ts == existing["ts"]:
            return RPT_SOURCE_PRIORITY.get(source, 9) < RPT_SOURCE_PRIORITY.get(
                existing["source"], 9
            )
        return False

    def _reindex(self, pk):
        for length in (1, 2, 3):
            prefix = pk[: length * 2]
            bucket = self._index.setdefault(prefix, [])
            if pk not in bucket:
                bucket.append(pk)

    def candidates(self, hop_hex):
        """Return the list of node dicts matching a path hop prefix."""
        bucket = self._index.get((hop_hex or "").lower(), [])
        return [self._nodes[pk] for pk in bucket if pk in self._nodes]

    def _has_loc(self, node):
        """Return True if a node has a usable (non-null, non-zero) location."""
        lat = node.get("lat")
        lon = node.get("lon")
        if lat is None or lon is None:
            return False
        return lat != 0.0 or lon != 0.0

    def resolve(self, hop_hex):
        """Return the first known name for a path hop prefix, or None."""
        cands = self.candidates(hop_hex)
        return cands[0]["name"] if cands else None

    def resolve_path(self, hops):
        """Resolve a list of hop prefixes to names, disambiguating by location.

        For each ambiguous hop (multiple candidates) the candidate whose
        location is closest to the previous and/or next unambiguous neighbour
        is chosen. The first hop only considers the next neighbour and the
        last hop only the previous one. Falls back to the first candidate when
        no neighbour location is available or no candidate has a location.
        """
        n = len(hops)
        cands = [self.candidates(h) for h in hops]

        def _loc(i):
            if len(cands[i]) == 1 and self._has_loc(cands[i][0]):
                return (cands[i][0]["lat"], cands[i][0]["lon"])
            return None

        names = []
        for i, cs in enumerate(cands):
            names.append(self._pick(cs, _loc(i - 1) if i > 0 else None,
                                    _loc(i + 1) if i < n - 1 else None))
        return names

    def _pick(self, cs, prev_loc, next_loc):
        """Choose the best node for a hop given up to two reference locations."""
        if not cs:
            return None
        refs = [loc for loc in (prev_loc, next_loc) if loc is not None]
        located = [c for c in cs if self._has_loc(c)]
        if not refs or not located:
            return cs[0]["name"]

        def score(c):
            return sum(
                haversine(c["lat"], c["lon"], lat, lon) for lat, lon in refs
            )

        return min(located, key=score)["name"]

    def __len__(self):
        return len(self._nodes)

    def to_cache(self):
        return [
            {
                "public_key": pk,
                "name": n["name"],
                "source": n["source"],
                "ts": n["ts"],
                "lat": n.get("lat"),
                "lon": n.get("lon"),
            }
            for pk, n in self._nodes.items()
        ]

    def load_cache(self):
        if not self.cache_path or not os.path.exists(self.cache_path):
            return 0
        try:
            with open(self.cache_path) as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            logging.warning(f"Failed to load rpt cache: {e}")
            return 0
        count = 0
        for entry in data:
            if self.add(
                entry.get("public_key"),
                entry.get("name"),
                entry.get("source", "cache"),
                entry.get("ts"),
                entry.get("lat"),
                entry.get("lon"),
            ):
                count += 1
        return count

    def save_cache(self):
        if not self.cache_path:
            return
        try:
            with open(self.cache_path, "w") as f:
                json.dump(self.to_cache(), f)
        except OSError as e:
            logging.warning(f"Failed to save rpt cache: {e}")


def parse_corescope_nodes(payload):
    """Extract (public_key, name, lat, lon) from a CoreScope /api/nodes response."""
    result = []
    for node in (payload or {}).get("nodes", []):
        pk = node.get("public_key")
        name = node.get("name")
        if pk and name:
            result.append((pk, name, node.get("lat"), node.get("lon")))
    return result


async def fetch_corescope_rpt_names(api_url, roles, page_size=1000):
    """Fetch repeater/room names from the CoreScope analyzer API."""
    fetched = []
    timeout = aiohttp.ClientTimeout(total=30)
    async with aiohttp.ClientSession() as session:
        for role in roles:
            offset = 0
            while True:
                params = {"role": role, "limit": page_size, "offset": offset}
                try:
                    async with session.get(api_url, params=params, timeout=timeout) as resp:
                        if resp.status != 200:
                            logging.warning(
                                f"CoreScope nodes fetch failed (role={role}): HTTP {resp.status}"
                            )
                            break
                        data = await resp.json()
                except (aiohttp.ClientError, asyncio.TimeoutError, ValueError) as e:
                    logging.warning(f"CoreScope nodes fetch error (role={role}): {e}")
                    break
                nodes = parse_corescope_nodes(data)
                fetched.extend(nodes)
                if not data.get("has_more") or not nodes:
                    break
                offset += len(nodes)
    return fetched


async def rpt_names_refresh_loop(interval_hours):
    global rpt_names
    while True:
        fetched = await fetch_corescope_rpt_names(RPT_NAMES_API_URL, RPT_NAMES_ROLES)
        added = 0
        for pk, name, lat, lon in fetched:
            if rpt_names.add(pk, name, source="internet", lat=lat, lon=lon):
                added += 1
        logging.info(
            f"Rpt names: fetched {len(fetched)} from CoreScope, "
            f"added {added}, total {len(rpt_names)}"
        )
        rpt_names.save_cache()
        await asyncio.sleep(interval_hours * 3600)


async def rpt_names_from_contacts():
    global rpt_names
    result = await mesh.commands.get_contacts()
    if result.type == EventType.ERROR:
        logging.warning(f"Rpt names: get_contacts error: {result.payload}")
        return
    for c in mesh.contacts.values():
        pk = c.get("public_key")
        name = c.get("adv_name")
        if pk and name:
            rpt_names.add(
                pk, name, source="advert", lat=c.get("adv_lat"), lon=c.get("adv_lon")
            )
    logging.info(
        f"Rpt names: seeded from {len(mesh.contacts)} contacts, total {len(rpt_names)}"
    )


def format_response(text, sender, hops, path_hash_size, path):
    text = text.strip()
    if len(text) > MAX_QUOTE_SIZE:
        text = text[: MAX_QUOTE_SIZE - 3] + "..."

    response = (
        f"@[{sender}]"
        f"re: {text} | "
        f"hops={hops} | "
        f"bytes/hop={path_hash_size} | "
        f"path={format_path(path, path_hash_size)}"
    )
    return response


def format_batch_response(text, sender, path_hash_size, path_info):
    text = text.strip()
    if len(text) > MAX_QUOTE_SIZE:
        text = text[: MAX_QUOTE_SIZE - 3] + "..."

    response = f"@[{sender}]re: {text}|{path_info}"
    return response


def split_message(message, max_length=115, split_at=" |;,+"):
    if len(message) <= max_length:
        return [message]

    mention = ""
    rest = message
    if message.startswith("@["):
        end = message.find("]")
        if end != -1:
            mention = message[: end + 1]
            rest = message[end + 1 :]

    limit = max(1, max_length - len(mention))

    def split_chunk(text, limit):
        if len(text) <= limit:
            return [text]
        cut = -1
        for i in range(limit - 1, -1, -1):
            if text[i] in split_at:
                cut = i
                break
        if cut == -1:
            cut = limit
        else:
            cut += 1  # include separator
        first = text[:cut]
        rest = text[cut:].lstrip()
        return [first] + split_chunk(rest, limit)

    raw_parts = split_chunk(rest, limit)
    total = len(raw_parts)
    result = []
    for idx, part in enumerate(raw_parts, start=1):
        sep = "\n" if (idx > 1 and split_at == "\n") else ""
        result.append(f"{idx}/{total} {mention}{sep}{part}".strip())
    return result


async def send_to_discord(chan_name: str, message: dict, extra_message: str=""):
    """Send a MeshCore message to the corresponding Discord channel."""
    discord_chan_id = MC_CHAN_TO_DISCORD_CHAN_ID.get(chan_name)
    if not discord_chan_id or not discord_bot:
        return

    if not discord_bot.is_ready():
        logging.warning("Discord bot not ready, skipping message")
        return

    sender = message.get("sender", "unknown")
    text = message.get("message", "") + " " + extra_message
    text = text.strip()

    discord_msg = f"**[{sender}]** {text}"

    logging.info(f"Attempting to send to Discord channel {discord_chan_id}")
    channel = discord_bot.get_channel(discord_chan_id)
    if channel:
        await channel.send(discord_msg, suppress_embeds=True)
        logging.info(f"Sent to Discord channel {discord_chan_id}: {discord_msg}")
    else:
        logging.warning(f"Discord channel {discord_chan_id} not found")


async def start_discord_bot():
    """Initialize and start Discord bot in background."""
    global discord_bot

    if not DISCORD_BOT_TOKEN:
        logging.warning("No Discord bot token configured")
        discord_ready.set()
        return

    intents = discord.Intents.default()
    intents.message_content = True
    discord_bot = commands.Bot(command_prefix='!', intents=intents)

    @discord_bot.event
    async def on_ready():
        logging.info(f'Discord bot logged in as {discord_bot.user}')
        discord_ready.set()

    try:
        await discord_bot.start(DISCORD_BOT_TOKEN)
    except Exception as e:
        logging.error(f"Discord bot failed to start: {e}")
        discord_ready.set()


async def main():
    logging.info(f"Connecting to {SERIAL_PORT} ...")
    global mesh
    try:
        mesh = await MeshCore.create_serial(
            SERIAL_PORT,
            115200,
            debug=False,
            auto_reconnect=True,
            max_reconnect_attempts=sys.maxsize,
        )
    except Exception as e:
        logging.error(e)
        exit(1)
    logging.info("Connected.")

    result = await mesh.commands.send_appstart()

    if result.type == EventType.ERROR:
        logging.error(f"Error getting device info: {pformat(result.payload)}")
        exit(1)
    global companion_settings
    companion_settings = result.payload
    logging.info(f"companion_settings = {pformat(companion_settings)}")
    logging.info(f"name = {companion_settings.get('name')}")

    await mesh.start_auto_message_fetching()

    global channels
    for idx in range(8):
        try:
            result = await mesh.commands.get_channel(idx)
            if result.type == EventType.ERROR:
                continue

            payload = result.payload

            name = payload.get("name") or payload.get("channel_name") or ""
            channels[name] = idx
            logging.info(f"Channel {idx}: {name}")

        except Exception as e:
            logging.error(f"Channel read error {idx}: {e}")

    # Seed the repeater-name database: local cache, then CoreScope (internet),
    # then adverts already seen by this device.
    global rpt_names
    rpt_names = RptNames(cache_path=RPT_NAMES_CACHE_FILE)
    loaded = rpt_names.load_cache()
    logging.info(f"Rpt names: loaded {loaded} from cache, total {len(rpt_names)}")

    asyncio.create_task(rpt_names_refresh_loop(RPT_NAMES_REFRESH_HOURS))

    async def rpt_names_new_contact(event):
        c = event.payload
        pk = c.get("public_key")
        name = c.get("adv_name")
        if pk and name and rpt_names.add(
            pk, name, source="advert", lat=c.get("adv_lat"), lon=c.get("adv_lon")
        ):
            logging.info(f"Rpt names: new advert {name}")

    mesh.subscribe(EventType.NEW_CONTACT, rpt_names_new_contact)

    try:
        await rpt_names_from_contacts()
    except Exception as e:
        logging.error(f"Rpt names contacts seed error: {e}")

    # Start Discord bot in background (non-blocking)
    asyncio.create_task(start_discord_bot())

    # Wait for Discord to be ready (with timeout)
    try:
        await asyncio.wait_for(discord_ready.wait(), timeout=60)
    except asyncio.TimeoutError:
        logging.warning("Discord bot did not become ready within 60 seconds")

    @batch_by_pkt_hash(window_seconds=WINDOW_SECONDS)
    @filter_events(CHANNELS)
    async def channel_handler(event: EventType):
        logging.info(f"event:\n{pformat(event)}")
        return event

    @once_per_pkt_hash(ttl=20)
    @filter_events(CHANNELS, trigger=contains_path_trigger)
    async def path_handler(event: EventType):
        logging.info(f"path event:\n{pformat(event)}")
        await process_path_event(event)
        return event

    @once_per_pkt_hash(ttl=20)
    async def discord_forwarder(event):
        """Forward MeshCore messages to Discord."""
        payload = event.payload
        chan_name = payload.get("chan_name")
        # Only forward channels that have Discord mapping
        if chan_name not in MC_CHAN_TO_DISCORD_CHAN_ID:
            return
        message = decrypt_message(payload["payload"])
        if not message:
            return
        logging.info(f"discord_forwarder: full event payload:\n{pformat(payload)}")
        logging.info(f"discord_forwarder: decrypted message:\n{pformat(message)}")
        # Do not forward messages sent by Bot
        sender = message.get('sender')
        bot_name = companion_settings.get('name')
        logging.info(f"sender = {sender}; bot_name = {bot_name};")

        if sender == bot_name:
            logging.info(f"Skipping forwarding message sent by {bot_name}")
            return

        if ADD_CORESCOPE_LINK:
            payload_hex = payload.get("payload")
            logging.info(f"Calculating corescope hash for {payload_hex}")
            corescope_hash = compute_content_hash(payload_hex)
            analyzer_url = CORESCOPE_URL.format(corescope_hash=corescope_hash)
            extra_message = f"[[go to analyzer]]({analyzer_url})"
            logger.info(chan_name + " -> " + message.get("message", "") + " " + analyzer_url)
        else:
            extra_message = ""
        region = match_region(payload)
        if region:
            extra_message = f"[region: {region}] " + extra_message
        logging.info(f"discord_forwarder: forwarding {pformat(message)} from {sender} on {chan_name}")
        await send_to_discord(chan_name, message, extra_message)

    async def main_handler(event: EventType):
        logging.info(f"main_handler: received event type {event.type}")
        await channel_handler(event)
        await path_handler(event)
        await discord_forwarder(event)

    mesh.subscribe(EventType.RX_LOG_DATA, main_handler)

    logging.info("Bot running.")

    while True:
        await asyncio.sleep(1)


if __name__ == "__main__":
    asyncio.run(main())
