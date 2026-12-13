from types import SimpleNamespace
import testbot as sut


def test_format_path():
    assert sut.format_path(path="11d7") == "11,d7"
    assert sut.format_path(path="11d7", path_hash_size=1) == "11,d7"
    assert sut.format_path(path="11d7", path_hash_size=2) == "11d7"
    assert sut.format_path(path="11d7aa4388a3", path_hash_size=1) == "11,d7,aa,43,88,a3"
    assert sut.format_path(path="11d7aa4388a3", path_hash_size=2) == "11d7,aa43,88a3"
    assert sut.format_path(path="11d7aa4388a3", path_hash_size=3) == "11d7aa,4388a3"
    assert sut.format_path("11d7aa4388a3", 3) == "11d7aa,4388a3"


def test_decrypt_message():
    payload = "150211d7354845b517f10657ccdb4f05582892d9a229f66149d5e35b53c795e47a934b2f928d880c7d3f6967502179c9d3005e157f7e69c51ebcbc5e9f853d7afdbf0d9f8134ab4a4e6c01bcc02efb618cf582c97056b7ffd68ce1fcbade6ffd3bc9b7c7e11ba3"
    assert sut.decrypt_message(payload) == {
        "flags": 0,
        "message": "@[rotaliator🚲]pong | hops=1 | bytes/hop=None | path=unknown",
        "sender": "Bot Puławy🏭",
        "timestamp": 1779820086,
    }


def test_format_response():
    text = "test 123"
    sender = "Janusz"
    hops = 2
    path_hash_size = 1
    path = "11d7"
    assert (
        sut.format_response(text, sender, hops, path_hash_size, path)
        == "@[Janusz]re: test 123 | hops=2 | bytes/hop=1 | path=11,d7"
    )
    text = "123456789012345678901"
    assert (
        sut.format_response(text, sender, hops, path_hash_size, path)
        == "@[Janusz]re: 123456789012345... | hops=2 | bytes/hop=1 | path=11,d7"
    )
    text = "Test ze spacją "
    assert (
        sut.format_response(text, sender, hops, path_hash_size, path)
        == "@[Janusz]re: Test ze spacją | hops=2 | bytes/hop=1 | path=11,d7"
    )


def test_prepare_response():
    events = [
        SimpleNamespace(
            payload={
                "chan_name": "#bot-test",
                "path": "",
                "path_hash_size": 2,
                "path_len": 0,
                "payload": "15403543d4d411182578e3380795a6f69f98a28178c7b91e5760b3657eca603e1132130af8",
                "pkt_hash": 3681665355,
            },
        ),
        SimpleNamespace(
            payload={
                "chan_name": "#bot-test",
                "path": "11ab",
                "path_hash_size": 2,
                "path_len": 1,
                "payload": "154111ab3543d4d411182578e3380795a6f69f98a28178c7b91e5760b3657eca603e1132130af8",
                "pkt_hash": 3681665355,
            },
        ),
        SimpleNamespace(
            payload={
                "chan_name": "#bot-test",
                "path": "d7c7",
                "path_hash_size": 2,
                "path_len": 1,
                "payload": "1541d7c73543d4d411182578e3380795a6f69f98a28178c7b91e5760b3657eca603e1132130af8",
                "pkt_hash": 3681665355,
            }
        ),
    ]
    response = sut.prepare_response(events)
    assert (
        response
        == "@[rotaliator🚲]re: Test again|path1=direct; path2=11ab; path3=d7c7"
    )


def test_split_message():
    short_message = "@[rotaliator🚲]re: Test again|path1=direct; path2=11ab; path3=d7c7"
    splitted_message = sut.split_message(short_message, max_length=100)
    assert splitted_message == [short_message]


    splitted_message = sut.split_message(short_message, max_length=50)
    assert splitted_message == [
        "1/2 @[rotaliator🚲]re: Test again|path1=direct;",
        "2/2 @[rotaliator🚲]path2=11ab; path3=d7c7",
    ]

    long_message = "@[rotaliator🚲]re: Test again|path1=direct; path2=11ab00,ababab,123456; path3=d7c700,ababab,123456"
    splitted_message = sut.split_message(long_message, max_length=90)
    assert splitted_message == [
        "1/2 @[rotaliator🚲]re: Test again|path1=direct; path2=11ab00,ababab,123456; path3=d7c700,",
        "2/2 @[rotaliator🚲]ababab,123456",
    ]


def test_split_message_newline():
    message = "@[rotaliator🚲]re: path test | hops: 3\nFA12: PL Testowy RPT\n8B33: RZ_SO8M_RPT"
    assert sut.split_message(message, split_at="\n") == [message]


def test_split_message_newline_long():
    message = (
        "@[rotaliator🚲]re: path test | hops: 3\n"
        "FA12: PL Testowy RPT\n"
        "8B33: RZ_SO8M_RPT\n"
        "C0DE: unknown"
    )
    assert sut.split_message(message, max_length=60, split_at="\n") == [
        "1/2 @[rotaliator🚲]re: path test | hops: 3\nFA12: PL Testowy RPT",
        "2/2 @[rotaliator🚲]\n8B33: RZ_SO8M_RPT\nC0DE: unknown",
    ]


test_path_events1 = [
        SimpleNamespace(
            payload={'path': '7a9b8d028b009c3d2d8c8cf2435dd7c7',
                     'path_hash_size': 2},
        ),
        SimpleNamespace(
            payload={'path': '7a9b8d028b009c3d2d8c8cf2435dd7c711ab',
                     'path_hash_size': 2}
        ),
        SimpleNamespace(
            payload={'path': '7a9b8d028b009c3d2d8c8cf2435dd7c7aaf5',
                     'path_hash_size': 2}
        ),
]

test_path_events2 = [
        SimpleNamespace(
            payload={'path': '7a9b8d028b00',
                     'path_hash_size': 2},
        ),
        SimpleNamespace(
            payload={'path': '7a9b8d028b009c3d2d8c8cf2435dd7c7',
                     'path_hash_size': 2}
        ),
        SimpleNamespace(
            payload={'path': '7a9b8d028b009c3d2d8c8cf2435dd7c7aaf5',
                     'path_hash_size': 2}
        ),
]

def test_format_paths():
    paths = sut.format_paths(test_path_events1, 2)
    assert paths == [
        "path1=7a9b,8d02,8b00,9c3d,2d8c,8cf2,435d,d7c7",
        "path2=7a9b,8d02,8b00,9c3d,2d8c,8cf2,435d,d7c7,11ab",
        "path3=7a9b,8d02,8b00,9c3d,2d8c,8cf2,435d,d7c7,aaf5",
    ]

def test_format_paths_compact():
    paths = sut.format_paths_compact(test_path_events1, 2)
    assert paths == [
        "path1=7a9b,8d02,8b00,9c3d,2d8c,8cf2,435d,d7c7",
        "path2=path1+11ab",
        "path3=path1+aaf5",
    ]
    paths = sut.format_paths_compact(test_path_events2, 2)
    assert paths == [
        "path1=7a9b,8d02,8b00",
        "path2=path1+9c3d,2d8c,8cf2,435d,d7c7",
        "path3=path2+aaf5",
    ]


def test_compute_region_transport_code():
    pkt_payload = bytes.fromhex(
        "3522f0283d114a131d5b3e83d7ea940f9dcb9515015ffe93e9c2b4fce85881effd527f"
    )
    code = sut.compute_region_transport_code("#pl-lu", 5, pkt_payload)
    assert code.hex() == "2501"


def test_match_region():
    pkt_payload = bytes.fromhex(
        "3522f0283d114a131d5b3e83d7ea940f9dcb9515015ffe93e9c2b4fce85881effd527f"
    )
    sut.REGIONS = ["#pl", "#pl-lu", "#pl-sk", "#pl-mz"]
    payload = {
        "transport_code": "25010000",
        "payload_type": 5,
        "pkt_payload": pkt_payload,
    }
    assert sut.match_region(payload) == "pl-lu"


def test_match_region_no_transport_code():
    sut.REGIONS = ["#pl-lu"]
    payload = {"payload_type": 5, "pkt_payload": b"\x00"}
    assert sut.match_region(payload) is None


def test_rpt_names_resolve():
    r = sut.RptNames()
    pk = "997997dd55e2457ee4bef8fadf848fdd509cbe67ef80c38eca858f95778cca3e"
    assert r.add(pk, "PL/LD/RPT Olechow", source="internet") is True
    assert r.resolve("9979") == "PL/LD/RPT Olechow"
    assert r.resolve("99") == "PL/LD/RPT Olechow"
    assert r.resolve("997997") == "PL/LD/RPT Olechow"
    assert r.resolve("zzzz") is None
    assert len(r) == 1


def test_rpt_names_resolve_case_insensitive():
    r = sut.RptNames()
    r.add("ab" + "c" * 62, "RPT X", source="internet")
    assert r.resolve("AB") == "RPT X"


def test_rpt_names_override_fresher():
    r = sut.RptNames()
    pk = "aa" + "0" * 62
    assert r.add(pk, "old name", source="cache", ts=100.0) is True
    assert r.add(pk, "new name", source="internet", ts=200.0) is True
    assert r.resolve("aa") == "new name"


def test_rpt_names_no_overwrite_stale():
    r = sut.RptNames()
    pk = "aa" + "0" * 62
    assert r.add(pk, "fresh name", source="internet", ts=200.0) is True
    assert r.add(pk, "stale name", source="cache", ts=100.0) is False
    assert r.resolve("aa") == "fresh name"


def test_rpt_names_collision_first_candidate():
    r = sut.RptNames()
    assert r.add("11" + "a" * 62, "first", ts=1.0) is True
    assert r.add("11" + "b" * 62, "second", ts=2.0) is True
    assert r.resolve("11") == "first"


def test_rpt_names_resolve_path_nearest():
    r = sut.RptNames()
    r.add("bb" + "0" * 62, "BB RPT", lat=50.0, lon=20.0)
    r.add("cc" + "0" * 62, "CC RPT", lat=50.2, lon=20.2)
    r.add("aa" + "1" * 62, "AA near", lat=50.1, lon=20.1)
    r.add("aa" + "2" * 62, "AA far", lat=55.0, lon=20.0)
    assert r.resolve_path(["bb", "aa", "cc"]) == ["BB RPT", "AA near", "CC RPT"]


def test_rpt_names_resolve_path_neighbor_ambiguous():
    r = sut.RptNames()
    r.add("aa" + "0" * 62, "AA", lat=50.0, lon=20.0)
    r.add("bb" + "1" * 62, "BB near", lat=50.1, lon=20.1)
    r.add("bb" + "2" * 62, "BB far", lat=55.0, lon=20.0)
    r.add("cc" + "1" * 62, "CC one", lat=55.1, lon=20.1)
    r.add("cc" + "2" * 62, "CC two", lat=55.2, lon=20.2)
    assert r.resolve_path(["aa", "bb", "cc"]) == ["AA", "BB near", "CC one"]


def test_rpt_names_resolve_path_no_location_fallback():
    r = sut.RptNames()
    r.add("aa" + "0" * 62, "AA", lat=50.0, lon=20.0)
    r.add("bb" + "1" * 62, "BB first")
    r.add("bb" + "2" * 62, "BB second")
    assert r.resolve_path(["aa", "bb"]) == ["AA", "BB first"]


def test_rpt_names_resolve_path_first_and_last():
    r = sut.RptNames()
    r.add("aa" + "1" * 62, "AA near", lat=50.1, lon=20.1)
    r.add("aa" + "2" * 62, "AA far", lat=55.0, lon=20.0)
    r.add("bb" + "0" * 62, "BB", lat=50.0, lon=20.0)
    assert r.resolve_path(["aa", "bb"]) == ["AA near", "BB"]
    assert r.resolve_path(["bb", "aa"]) == ["BB", "AA near"]


def test_rpt_names_cache_roundtrip(tmp_path):
    cache = tmp_path / "rpt.json"
    r = sut.RptNames(cache_path=str(cache))
    r.add("11" + "a" * 62, "RPT A", source="internet", ts=123.0)
    r.save_cache()

    r2 = sut.RptNames(cache_path=str(cache))
    assert r2.load_cache() == 1
    assert r2.resolve("11") == "RPT A"


def test_parse_corescope_nodes():
    payload = {
        "nodes": [
            {"public_key": "abc123", "name": "RPT A", "lat": 51.0, "lon": 22.0},
            {"public_key": "", "name": "skip empty key"},
            {"public_key": "def456", "name": None},
            {"name": "skip missing key"},
        ]
    }
    assert sut.parse_corescope_nodes(payload) == [("abc123", "RPT A", 51.0, 22.0)]


def _path_events(path, path_hash_size, path_len):
    return [
        SimpleNamespace(
            payload={
                "chan_name": "#bot-test",
                "path": path,
                "path_hash_size": path_hash_size,
                "path_len": path_len,
                "payload": "00",
            },
        ),
    ]


def test_contains_path_trigger():
    assert sut.contains_path_trigger("path do testu") is True
    assert sut.contains_path_trigger("PATH test") is True
    assert sut.contains_path_trigger("test path") is False


def test_format_path_response():
    assert (
        sut.format_path_response("path test", "Janusz", 3)
        == "@[Janusz]re: path test | hops: 3"
    )


def test_prepare_path_response(monkeypatch):
    monkeypatch.setattr(
        sut, "decrypt_message", lambda p: {"sender": "rotaliator🚲", "message": "path test"}
    )
    r = sut.RptNames()
    r.add("fa12" + "0" * 60, "PL Testowy RPT")
    r.add("8b33" + "0" * 60, "RZ_SO8M_RPT")
    monkeypatch.setattr(sut, "rpt_names", r)

    events = _path_events("fa128b33c0de", 2, 3)
    assert sut.prepare_path_response(events) == (
        "@[rotaliator🚲]re: path test | hops: 3\n"
        "fa12: PL Testowy RPT\n"
        "8b33: RZ_SO8M_RPT\n"
        "c0de: unknown"
    )


def test_prepare_path_response_one_byte(monkeypatch):
    monkeypatch.setattr(
        sut, "decrypt_message", lambda p: {"sender": "rotaliator🚲", "message": "path test"}
    )
    monkeypatch.setattr(sut, "rpt_names", sut.RptNames())

    events = _path_events("f1a2b3", 1, 3)
    assert sut.prepare_path_response(events) == (
        "@[rotaliator🚲]re: path test | hops: 3\n"
        "wymagane co najmniej 2 bajty na ścieżkę"
    )


def test_prepare_path_response_direct(monkeypatch):
    monkeypatch.setattr(
        sut, "decrypt_message", lambda p: {"sender": "rotaliator🚲", "message": "path test"}
    )
    monkeypatch.setattr(sut, "rpt_names", sut.RptNames())

    events = _path_events("", 1, 0)
    assert sut.prepare_path_response(events) == (
        "@[rotaliator🚲]re: path test | hops: 0\n"
        "direct"
    )
