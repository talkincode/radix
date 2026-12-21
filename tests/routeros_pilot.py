"""A05, A06, A09 and A11. Exercise the offline checker with invented records."""
from itertools import combinations
import json
from pathlib import Path
import subprocess
import sys
import tempfile


CHECKER = Path(__file__).resolve().parents[1] / "tools" / "routeros_pilot.py"
FAMILIES = ("ipv4", "ipv6")
SCENARIOS = ("A05", "A06", "A09", "A11")
CANARY = b"unpublishable-fixture-value"


def fixture():
    # A record labelled hardware below is also entirely invented. No case
    # in this suite supplies actual hardware evidence or a network target.
    def device(alias, vlan, retained):
        probes = dict(allowed=True, cross=False, held_before=True, held=retained, fresh=retained)
        return dict(port=alias, grant=alias, session=alias, accepted=True,
                    vlan=vlan, installed_vlan=vlan, reauthenticated=retained,
                    initial_trace=alias, reauth_trace=3 if retained else 2, full_eap=True,
                    reauth_decision="accept" if retained else "reject_revoked",
                    ipv4=probes.copy(), ipv6=probes.copy())

    return dict(format=1, source="synthetic", commit="ab" * 20,
                observed_at="2026-01-02T03:04:05Z", routeros="7.16.2",
                transport="udp", nas_family=4,
                revocation=dict(committed=True, reply="ack", owner_confirmed=True,
                                target=dict(port=1, grant=1, session=1),
                                survivor=dict(port=65535, grant=65535, session=65535),
                                removed_a=True, retained_b=True),
                devices=dict(A=device(1, 10, False), B=device(65535, 20, True)))


def blank(value):
    if isinstance(value, dict):
        return {k: blank(v) for k, v in value.items()}
    return None


def changed(path, value):
    record = fixture()
    node = record
    *parents, field = path.split(".")
    for key in parents:
        node = node[key]
    node[field] = value
    return record


def invoke(root, code, data=b"", *args):
    if not isinstance(data, bytes):
        data = json.dumps(data).encode()
    result = subprocess.run([sys.executable, CHECKER, *args], cwd=root,
                            input=data, capture_output=True, timeout=5)
    assert CANARY not in result.stdout + result.stderr
    assert result.returncode == code, (code, result.returncode)
    assert not list(root.iterdir()), "Unexpected report or state file"
    if code == 2:
        assert not result.stdout and result.stderr.strip()
        assert b"Traceback" not in result.stderr
        return result.stderr
    assert not result.stderr
    return json.loads(result.stdout)


def check(root, data, code):
    report = invoke(root, code, data)
    assert set(report["scenarios"]) == set(SCENARIOS)
    assert set(report["families"]) == set(FAMILIES)
    for family in report["families"].values():
        assert set(family) == {"isolation", "revocation"}
    for name in ("missing", "failures"):
        assert report[name] == sorted(set(report[name]))
    assert bool(report["failures"]) == (code == 1)
    if code == 0:
        assert not report["missing"]
        assert set(report["scenarios"].values()) == {"consistent"}
        assert all(set(f.values()) == {"consistent"} for f in report["families"].values())
        assert report["checks"] == dict(bindings="consistent", authorization="consistent",
                                         installed_vlan="consistent", commit="consistent",
                                         reply="ack", nas="consistent",
                                         reauthentication="consistent")
    if isinstance(data, dict) and data.get("source"):
        assert report["source"] == data["source"]
    if code == 0 and report["source"] == "hardware":
        assert report["hardware_admission"] == "review_required"
    else:
        assert report["hardware_admission"] == "unknown"
    return report


def observations(root):
    template = invoke(root, 0, b"", "--template")
    assert template == dict(blank(fixture()), format=1)
    for empty in (template, {"format": 1}):
        result = check(root, empty, 3)
        assert result["missing"] and set(result["scenarios"].values()) == {"unknown"}

    for transport in ("udp", "radsec"):
        for family in (4, 6):
            check(root, dict(fixture(), transport=transport, nas_family=family), 0)
    check(root, dict(fixture(), source="hardware"), 0)
    check(root, dict(fixture(), source="hardware", observed_at=None), 3)

    # The protocol result cannot replace a separate observation of removal
    # or connectivity. Keep the traffic verdict when only the reply is lost.
    for reply, code, verdict in (("nak", 1, "failed"), ("timeout", 3, "unknown"),
                                 (None, 3, "unknown")):
        result = check(root, changed("revocation.reply", reply), code)
        assert result["checks"]["reply"] == reply
        assert result["scenarios"]["A06"] == verdict
        assert result["scenarios"]["A11"] == "consistent"
    missing = check(root, changed("revocation.removed_a", None), 3)
    assert missing["checks"]["reply"] == "ack" and missing["checks"]["nas"] == "unknown"
    assert missing["scenarios"]["A06"] == missing["scenarios"]["A11"] == "unknown"
    assert "revocation.removed_a" in missing["missing"]

    # An observed port discrepancy does not change the recorded decision.
    mismatch = check(root, changed("devices.B.installed_vlan", 10), 1)
    assert mismatch["checks"]["authorization"] == "consistent"
    assert mismatch["checks"]["installed_vlan"] == mismatch["scenarios"]["A05"] == "failed"
    assert mismatch["families"]["ipv4"]["isolation"] == "consistent"

    for path, value in (("revocation.committed", False), ("revocation.removed_a", False),
                        ("revocation.retained_b", False), ("revocation.owner_confirmed", False),
                        ("devices.A.accepted", False), ("devices.A.vlan", 20),
                        ("devices.A.reauthenticated", True), ("devices.B.reauthenticated", False)):
        report = check(root, changed(path, value), 1)
        assert path in report["failures"], path
    for alias in ("port", "grant", "session"):
        collision = check(root, changed(f"devices.B.{alias}", 1), 1)
        assert collision["checks"]["bindings"] == "failed"
        assert collision["scenarios"]["A05"] == collision["scenarios"]["A11"] == "failed"

    for family, other in (("ipv4", "ipv6"), ("ipv6", "ipv4")):
        for device in ("A", "B"):
            for field in ("allowed", "cross", "held_before", "held", "fresh"):
                isolation = field in ("allowed", "cross")
                scenario = "A09" if isolation else "A11"
                kind = "isolation" if isolation else "revocation"
                path = f"devices.{device}.{family}.{field}"
                wrong = not fixture()["devices"][device][family][field]
                invalid = changed(path, wrong)
                failed = check(root, invalid, 1)
                assert path in failed["failures"]
                assert failed["scenarios"][scenario] == "failed"
                assert failed["families"][family][kind] == "failed"
                assert failed["families"][other][kind] == "consistent"

                # A known leak or loss of B remains actionable even when
                # the other family has no evidence for the same observation.
                del invalid["devices"][device][other][field]
                partial = check(root, invalid, 1)
                assert partial["scenarios"][scenario] == "unknown"
                assert partial["families"][other][kind] == "unknown"
                assert path in partial["failures"]
                assert f"devices.{device}.{other}.{field}" in partial["missing"]
                incomplete = check(root, changed(path, None), 3)
                assert incomplete["scenarios"][scenario] == "unknown"
                assert path in incomplete["missing"]


def revocation_evidence(root):
    # Older records still establish isolation. Do not infer the session
    # selected for control or the existence of an already working flow.
    legacy = fixture()
    for phase in ("target", "survivor"):
        del legacy["revocation"][phase]
    for row in legacy["devices"].values():
        for family in FAMILIES:
            del row[family]["held_before"]
    report = check(root, legacy, 3)
    assert len(report["missing"]) == 10
    assert report["scenarios"] == dict(A05="consistent", A09="consistent",
                                       A06="unknown", A11="unknown")

    for phase, name, other in (("target", "A", 65535), ("survivor", "B", 1)):
        for key in ("port", "grant", "session"):
            path = f"revocation.{phase}.{key}"
            for alias in (other, 42):
                result = check(root, changed(path, alias), 1)
                assert result["failures"] == [path]
                assert result["checks"]["reply"] == "ack"
                assert result["checks"]["nas"] == "failed"
                assert result["scenarios"]["A06"] == result["scenarios"]["A11"] == "failed"
                assert result["scenarios"]["A05"] == result["scenarios"]["A09"] == "consistent"
            partial = changed(path, other)
            del partial["devices"][name][key]
            result = check(root, partial, 1)
            assert path in result["failures"] and result["checks"]["nas"] == "unknown"
            for missing in (path, f"devices.{name}.{key}"):
                result = check(root, changed(missing, None), 3)
                assert result["missing"] == [missing]
                assert result["checks"]["nas"] == "unknown"
    for device in ("A", "B"):
        for family in FAMILIES:
            path = f"devices.{device}.{family}.held_before"
            result = check(root, changed(path, None), 3)
            assert result["scenarios"]["A06"] == result["scenarios"]["A11"] == "unknown"
            assert result["scenarios"]["A09"] == "consistent"
    check(root, fixture(), 0)


def reauthentication(root):
    def verify(data, code):
        report = check(root, data, code)
        status = "unknown" if report["missing"] else "failed" if code else "consistent"
        assert report["checks"]["reauthentication"] == status
        assert report["scenarios"] == dict(A05="consistent", A09="consistent",
                                           A06=status, A11=status)
        assert report["checks"]["nas"] == "consistent" and report["checks"]["reply"] == "ack"
        assert all(f["revocation"] == "consistent" for f in report["families"].values())
        return report

    legacy = dict(fixture(), source="hardware")
    paths = []
    for name, row in legacy["devices"].items():
        for key in ("initial_trace", "reauth_trace", "full_eap", "reauth_decision"):
            del row[key]
            path = f"devices.{name}.{key}"
            paths.append(path)
            assert verify(changed(path, None), 3)["missing"] == [path]
    assert verify(legacy, 3)["missing"] == sorted(paths)

    for name, wrong in (("A", "accept"), ("B", "reject_revoked")):
        path = f"devices.{name}.reauth_decision"
        assert verify(changed(path, "timeout"), 3)["missing"] == [path]
        for decision in (wrong, "reject_other"):
            assert verify(changed(path, decision), 1)["failures"] == [path]
        cached = f"devices.{name}.full_eap"
        assert verify(changed(cached, False), 1)["failures"] == [cached]

    for left, right in combinations([p for p in paths if p.endswith("_trace")], 2):
        _, name, key = left.split(".")
        reused = changed(right, fixture()["devices"][name][key])
        assert verify(reused, 1)["failures"] == sorted([left, right])
        reused["devices"]["B"]["reauth_decision"] = "timeout"
        partial = verify(reused, 1)
        assert partial["failures"] == sorted([left, right])
        assert partial["missing"] == ["devices.B.reauth_decision"]
    verify(fixture(), 0)


def malformed(root):
    # Bound input by bytes, including whitespace. Duplicates must fail at
    # every level, including when the second value would conceal a failure.
    exact = json.dumps(fixture()).encode().ljust(65536)
    check(root, exact, 0)
    errors = [b"", b"[]", b"{}", b"\xff", b'{"format":1,"format":1}',
              b'{"format":1,"devices":{"A":{"ipv6":{"cross":true,"cross":false}}}}',
              b'{"format":1,"source":"' + CANARY + b'"}',
              b'{"format":1,"' + CANARY + b'":true}', exact + b" "]
    for path, value in (("format", True), ("format", 2), ("nas_family", 5),
                        ("transport", "tcp"), ("revocation.reply", "ok"),
                        ("routeros", "6.49.1"), ("commit", "ab" * 19),
                        ("observed_at", "2026-02-30T11:20:30Z"),
                        ("revocation.target.port", True), ("revocation.survivor.session", 0),
                        ("devices.A.ipv4.held_before", 1), ("devices.A.ipv4.cross", 0),
                        ("devices.A.ipv6.held", "false"),
                        ("devices.A.initial_trace", True), ("devices.B.reauth_trace", 65536),
                        ("devices.A.reauth_trace", 0), ("devices.B.full_eap", 1),
                        ("devices.A.reauth_decision", CANARY.decode()),
                        ("devices.B.port", True), ("devices.A.session", 65536),
                        ("devices.A.grant", 0), ("devices.A.vlan", 10.0),
                        ("devices.A.ipv4", []), ("devices.B.address", CANARY.decode())):
        errors.append(changed(path, value))
    messages = {invoke(root, 2, data) for data in errors}
    assert len(messages) == 1, "Malformed input must produce a generic diagnostic"


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Assertions required")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        observations(root)
        revocation_evidence(root)
        reauthentication(root)
        malformed(root)
        check(root, fixture(), 0)
    print("Offline pilot checks passed. Hardware admission remains unknown.")
