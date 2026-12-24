"""Reject disk data that cannot establish filesystem types."""

import json

import pytest

from computesec import checks, hostdata

VALID = {"blockdevices": [{"name": "sda1", "fstype": "ntfs"}]}
INVALID = [
    {"blockdevices": [None]},
    {"blockdevices": [{}]},
    {"blockdevices": [{"name": "sda1"}]},
    {"blockdevices": [{"name": 42, "fstype": "ntfs"}]},
    {"blockdevices": [{"name": "sda1", "fstype": 42}]},
    {"blockdevices": [{"name": "sda1", "fstype": None, "children": "bad"}]},
    {"blockdevices": [{"name": "sda1", "fstype": None, "children": [False]}]},
    {"blockdevices": [{"name": "sda1", "fstype": "ntfs", "mountpoints": 42}]},
]


@pytest.mark.parametrize("payload", INVALID)
def test_parser_rejects_incomplete_or_malformed_nodes(payload):
    parsed, error = hostdata.parse_lsblk(json.dumps(payload))
    assert parsed is None
    assert error


@pytest.mark.parametrize("payload", INVALID)
def test_cache_rejects_malformed_disk_data(payload, tmp_path, monkeypatch):
    monkeypatch.setattr(hostdata, "_data_dir", lambda create=True: str(tmp_path))
    (tmp_path / hostdata.CACHE_NAME).write_text(json.dumps({
        "steps": {"lsblk": {"data": payload}},
    }))
    assert hostdata.HostData.load().payload == {}


def test_parser_can_skip_malformed_prefix_object():
    text = json.dumps(INVALID[1]) + "\n" + json.dumps(VALID)
    parsed, error = hostdata.parse_lsblk(text)
    assert parsed == VALID
    assert not error


@pytest.mark.parametrize("rc,payload", [(0, {}), (0, INVALID[4]), (1, {"blockdevices": []})])
def test_invalid_live_output_does_not_displace_snapshot(monkeypatch, rc, payload):
    monkeypatch.setattr(checks, "IN_FLATPAK", False)
    monkeypatch.setattr(hostdata, "CURRENT", hostdata.HostData({
        "steps": {"lsblk": {"data": VALID}},
    }))
    monkeypatch.setattr(checks, "run", lambda *_: (rc, json.dumps(payload)))
    found, source = checks._ntfs_partitions()
    assert len(found) == 1
    assert "sda1" in found[0]
    assert source == "lsblk（用户提供）"


def test_mount_table_alone_cannot_prove_absence_of_windows(monkeypatch):
    monkeypatch.setattr(checks, "IN_FLATPAK", False)
    monkeypatch.setattr(hostdata, "CURRENT", hostdata.HostData())
    monkeypatch.setattr(checks, "_ntfs_partitions", lambda: ([], "/proc/mounts"))
    monkeypatch.setattr(checks, "_windows_installed", lambda: [])
    result = checks.check_ntfs()
    assert result.status == "unknown"
    assert checks.HabitsReport([result]).score is None


def test_valid_empty_and_null_children_are_allowed():
    for payload in ({"blockdevices": []}, {"blockdevices": [
        {"name": "sda", "fstype": None, "children": None},
    ]}):
        parsed, error = hostdata.parse_lsblk(json.dumps(payload))
        assert parsed == payload
        assert not error


@pytest.mark.parametrize("prefix", ["", "{prompt} "])
def test_deep_clipboard_json_returns_parser_error(monkeypatch, prefix):
    def too_deep(self, text, idx=0):
        if text.startswith('{"blockdevices"', idx):
            raise RecursionError
        raise ValueError

    monkeypatch.setattr(json.JSONDecoder, "raw_decode", too_deep)
    parsed, error = hostdata.parse_lsblk(prefix + json.dumps(VALID))
    assert parsed is None and error


def test_deep_live_json_falls_back_to_snapshot(monkeypatch):
    def too_deep(text):
        raise RecursionError

    monkeypatch.setattr(checks, "IN_FLATPAK", False)
    monkeypatch.setattr(hostdata, "CURRENT", hostdata.HostData({
        "steps": {"lsblk": {"data": VALID}},
    }))
    monkeypatch.setattr(checks, "run", lambda *_: (0, "{}"))
    monkeypatch.setattr(json, "loads", too_deep)
    found, source = checks._ntfs_partitions()
    assert found and source == "lsblk（用户提供）"


@pytest.mark.parametrize('first,last', [(VALID, {'blockdevices': []}), ({'blockdevices': []}, VALID)])
def test_clipboard_uses_last_complete_lsblk_output(first, last):
    text = '\n'.join(['{user} $ lsblk -J', json.dumps(first), '$ lsblk -J',
                      json.dumps(last), '{"prompt": 1}'])
    assert hostdata.parse_lsblk(text) == (last, '')


def test_clipboard_ignores_disk_tree_nested_in_other_output():
    text = json.dumps({'previous': VALID}) + '\n{user} $'
    parsed, error = hostdata.parse_lsblk(text)
    assert parsed is None and error


@pytest.mark.parametrize("sandbox,rc,expected", [
    (True, 0, ["snapshot"]),
    (False, 0, ["live"]),
    (False, 1, ["snapshot"]),
])
def test_disk_check_validates_only_selected_tree_once(monkeypatch, sandbox, rc, expected):
    snapshot = {"blockdevices": [{"name": "sda", "fstype": "ext4"}]}
    hd = hostdata.HostData({"steps": {"lsblk": {"data": snapshot}}})
    monkeypatch.setattr(hostdata, "CURRENT", hd)
    monkeypatch.setattr(checks, "IN_FLATPAK", sandbox)
    monkeypatch.setattr(checks, "run", lambda *_: (rc, json.dumps(snapshot)))
    monkeypatch.setattr(checks, "_windows_installed", lambda: [])
    calls = []
    validate = hostdata._lsblk_data_ok

    def record(tree):
        calls.append("snapshot" if tree is snapshot else "live")
        return validate(tree)

    monkeypatch.setattr(hostdata, "_lsblk_data_ok", record)
    monkeypatch.setitem(hostdata._STEP_DATA_OK, "lsblk", record)
    assert checks.check_ntfs().status == "good"
    assert calls == expected


def test_ntfs_device_with_multiple_parents_is_listed_once():
    # fakeRAID 上的 Windows：同一个阵列及其分区会出现在每块成员盘下面。
    array = {"name": "md126", "fstype": None, "children": [{"name": "md126p1", "fstype": "ntfs"}]}
    payload = {"blockdevices": [
        {"name": "sda", "fstype": "isw_raid_member", "children": [array]},
        {"name": "sdb", "fstype": "isw_raid_member", "children": [array]},
    ]}
    found = checks._ntfs_from_lsblk_json(payload)
    assert len(found) == 1
    assert found[0].startswith("/dev/md126p1 ")
