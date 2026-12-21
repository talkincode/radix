"""Check one sanitized wired pilot record on stdin, without contacting a NAS."""
import argparse
from datetime import datetime
import json
import re
import sys


MAX_BYTES = 65536
FAMILIES = ("ipv4", "ipv6")
DEVICES = {"A": 10, "B": 20}


def timestamp(value):
    pattern = r"[0-9]{4}(-[0-9]{2}){2}T[0-9]{2}(:[0-9]{2}){2}Z"
    if not isinstance(value, str) or not re.fullmatch(pattern, value):
        return False
    datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    return True


def number(limit):
    # JSON booleans must never be accepted as numeric aliases or VLANs.
    return lambda value: type(value) is int and 1 <= value <= limit


def flag(value):
    return type(value) is bool


BINDING = dict.fromkeys(("port", "grant", "session"), number(65535))
TRAFFIC = dict.fromkeys(("allowed", "cross", "held_before", "held", "fresh"), flag)
DEVICE = {
    **BINDING,
    "accepted": flag,
    "vlan": number(4094),
    "installed_vlan": number(4094),
    "reauthenticated": flag,
    "initial_trace": number(65535),
    "reauth_trace": number(65535),
    "full_eap": flag,
    "reauth_decision": lambda v: v in ("accept", "reject_revoked", "reject_other", "timeout"),
    **dict.fromkeys(FAMILIES, TRAFFIC),
}
SCHEMA = {
    "source": lambda v: v in ("synthetic", "hardware"),
    "commit": lambda v: isinstance(v, str) and re.fullmatch("[a-f0-9]{40}", v),
    "observed_at": timestamp,
    "routeros": lambda v: isinstance(v, str) and re.fullmatch(r"7\.[0-9]{1,3}(\.[0-9]{1,3})?", v),
    "transport": lambda v: v in ("udp", "radsec"),
    "nas_family": lambda v: type(v) is int and v in (4, 6),
    "revocation": {
        "committed": flag,
        "reply": lambda v: v in ("ack", "nak", "timeout"),
        "owner_confirmed": flag,
        "target": BINDING,
        "survivor": BINDING,
        "removed_a": flag,
        "retained_b": flag,
    },
    "devices": dict.fromkeys(DEVICES, DEVICE),
}


def unique_object(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def normalize(fields, schema):
    """Expand omitted observations to null, using only allowlisted field names."""
    if fields is None:
        fields = {}
    if not isinstance(fields, dict) or fields.keys() - schema.keys():
        raise ValueError
    record = {}
    for name, rule in schema.items():
        value = fields.get(name)
        if isinstance(rule, dict):
            value = normalize(value, rule)
        elif value is not None and not rule(value):
            raise ValueError
        record[name] = value
    return record


def read_record():
    raw = sys.stdin.buffer.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
    if not isinstance(data, dict):
        raise ValueError
    version = data.pop("format", None)
    if type(version) is not int or version != 1:
        raise ValueError
    return normalize(data, SCHEMA)


def assess(record):
    missing, failures = set(), set()

    def check(path, actual, expected):
        if actual is None:
            missing.add(path)
        elif actual != expected:
            failures.add(path)
        return {path}

    def status(paths):
        # An incomplete family cannot establish a dual-stack result. Preserve
        # every known violation independently, even when that result is unknown.
        if paths & missing:
            return "unknown"
        return "failed" if paths & failures else "consistent"

    context = {key for key, rule in SCHEMA.items() if not isinstance(rule, dict)}
    missing.update(key for key in context if record[key] is None)
    devices = record["devices"]
    identity, authorization, installed, reauth = set(), set(), set(), set()
    traces = {}
    baseline = {family: set() for family in FAMILIES}
    traffic = {family: set() for family in FAMILIES}
    for name, vlan in DEVICES.items():
        row = devices[name]
        prefix = f"devices.{name}."
        for key in BINDING:
            path = prefix + key
            identity.add(path)
            if row[key] is None:
                missing.add(path)
            elif devices["A"][key] == devices["B"][key]:
                failures.add(path)
        authorization |= check(prefix + "accepted", row["accepted"], True)
        authorization |= check(prefix + "vlan", row["vlan"], vlan)
        installed |= check(prefix + "installed_vlan", row["installed_vlan"], vlan)
        reauth |= check(prefix + "reauthenticated", row["reauthenticated"], name == "B")
        reauth |= check(prefix + "full_eap", row["full_eap"], True)
        decision = row["reauth_decision"]
        reauth |= check(prefix + "reauth_decision", None if decision == "timeout" else decision,
                        "accept" if name == "B" else "reject_revoked")
        # All four exchanges must have distinct observations, even across
        # devices. A missing trace must not hide reuse of a different one.
        for key in ("initial_trace", "reauth_trace"):
            path = prefix + key
            reauth.add(path)
            alias = row[key]
            if alias is None:
                missing.add(path)
            elif alias in traces:
                failures.update((traces[alias], path))
            else:
                traces[alias] = path
        for family in FAMILIES:
            probe = row[family]
            path = prefix + family + "."
            baseline[family] |= check(path + "allowed", probe["allowed"], True)
            baseline[family] |= check(path + "cross", probe["cross"], False)
            traffic[family] |= check(path + "held_before", probe["held_before"], True)
            for kind in ("held", "fresh"):
                traffic[family] |= check(path + kind, probe[kind], name == "B")

    revoke = record["revocation"]
    commit = check("revocation.committed", revoke["committed"], True)
    nas = identity.copy()
    for key in ("owner_confirmed", "removed_a", "retained_b"):
        nas |= check("revocation." + key, revoke[key], True)
    # Compare the last pre-action observation and the surviving session
    # independently. Neither a reply nor an operator flag supplies an alias.
    for phase, name, other in (("target", "A", "B"), ("survivor", "B", "A")):
        for key, actual in revoke[phase].items():
            path = f"revocation.{phase}.{key}"
            expected = devices[name][key]
            nas.add(path)
            if actual is None:
                missing.add(path)
            elif actual == devices[other][key] or (expected is not None and actual != expected):
                failures.add(path)
    reply = revoke["reply"]
    ack = check("revocation.reply", None if reply == "timeout" else reply, "ack")

    admitted = context | identity | authorization | installed
    isolation = admitted | baseline["ipv4"] | baseline["ipv6"]
    revoked = isolation | commit | nas | reauth | traffic["ipv4"] | traffic["ipv6"]
    report = {
        "format": 1,
        "source": record["source"],
        "hardware_admission": "unknown",
        "checks": {
            "bindings": status(identity),
            "authorization": status(authorization),
            "installed_vlan": status(installed),
            "commit": status(commit),
            "reply": reply,
            "nas": status(nas),
            "reauthentication": status(reauth),
        },
        "families": {family: {
            "isolation": status(baseline[family]),
            "revocation": status(traffic[family]),
        } for family in FAMILIES},
        "scenarios": {
            "A05": status(isolation),
            "A06": status(revoked | ack),
            "A09": status(isolation),
            "A11": status(revoked),
        },
        "missing": sorted(missing),
        "failures": sorted(failures),
    }
    if not missing and not failures and record["source"] == "hardware":
        report["hardware_admission"] = "review_required"
    return report, 1 if failures else 3 if missing else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", action="store_true", help="print a blank format 1 record")
    if parser.parse_args().template:
        print(json.dumps({"format": 1, **normalize({}, SCHEMA)}, indent=2))
        return 0
    try:
        report, code = assess(read_record())
    except (ValueError, RecursionError):
        # Never echo supplied keys, values or JSON parser diagnostics.
        print("Invalid pilot record. Use the format 1 template and sanitized fields only.",
              file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2))
    return code


if __name__ == "__main__":
    sys.exit(main())
