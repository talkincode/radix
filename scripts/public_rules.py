"""Offline Radix publication rules. Return rule names only, never matched values."""
import ipaddress
import re
from functools import lru_cache

RESTRICTED = re.compile(
    r"(?:^|/)(?:loc-memary/|\.ssh/|\.env(?:\..*)?$|radix\.toml$|id_(?:rsa|ed25519|ecdsa)$)"
    r"|^(?:data|target|dist|book)/|^\.cargo/config"
    r"|\.(?:db(?:-shm|-wal)?|sqlite\w*(?:-shm|-wal)?|key|token|csr|der|crt|pem|p12|pfx|"
    r"mobileconfig|pcap\w*|cap|rsc|backup|har|log|zip|tar|gz|7z|pdf)$", re.I)

RULES = {
    "personal-path": r"(?<!\w)(?:/(?:users|home|volumes)/|[a-z]:[\\/]+users[\\/]+)[^/\\\s]+",
    "internal-host": r"\b(?!enrollment\.Lab\b)[\w-]+\.(?:lan|corp|internal|lab|home|local|intranet)\b(?!\()"
                     r"|(?-i:\b(?:sshx?|scp))[^\S\n]+(?:[\w-]+@)?[\w-]+(?:\s|$)"
                     r"|\b(?:app|db|vpn)server\b",
    "private-link": r"(?:https?://[^\s]+/|git@[^\s]+[:/]|\.\./)radix[-_]ee\b|\b(?:https?|ssh)://[^/\s]+:[^/\s]+@",
    "device-identifier": r"\b(?:serial[-_ ]?(?:no|number)|device[-_]serial)\s*[:=]\s*[\"']?[\w-]{5,}(?![\w:])",
    "key-material": r"-----BEGIN (?:[A-Z0-9 ]*PRIVATE KEY-----|CERTIFICATE-----\s+[A-Za-z0-9+/]{16})",
    "authorization": r"\b(?:authorization:\s*(?:bearer|basic)|(?:set-)?cookie:)[^\S\n]+[\w+/=.-]{8,}",
    "credential": r"""(?<![\w-])(?:[\w-]+[_-])?(?:password|passwd|secret|api[_-]?key|token)\b["']?\s*[:=]\s*"""
                  r"""["']([^"'\n$]{4,})["']""",
    "credential-setting": r"(?m:^[ \t]*(?!id-token: write$)(?:export\s+)?(?:[\w-]+[_-])?"
                          r"(?:password|passwd|secret|api[_-]?key|token)\s*[:=]\s*"
                          r"(?!lab\.KEY$)[a-z0-9_+./=~!-]{5,}[ \t]*(?:#.*)?$)",
}
RULES = {name: re.compile(pattern, re.I) for name, pattern in RULES.items()}
SYNTHETIC_CREDENTIALS = {
    "tests/nas_policy_console.py": {"fixture-nas viewer cobalt harbor stone 31"},
    "tests/operator_console.py": {"fixture-admin ladder river sunrise 42", "invalid"},
    "tests/operator_passkeys.mjs": {"Synthetic incorrect passkey confirmation"},
    "crates/radix-server/tests/cli.rs": {"sensitive-value"},
    "docs/operations-manual.md": {"replace-with-strong-random-secret"},
}
FIELD_ID = re.compile(r"\b(?:(?:trace_id|session_id|nas_port)\s*[:=]\s*\d|ether\d+\b)", re.I)
EMAIL = re.compile(r"(?<![\w.+-])[\w.+-]+@([\w-]+(?:\.[\w-]+)*\.[a-z][\w-]*)", re.I)
MAC = re.compile(r"(?<![\w:])(?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2}(?![\w:])", re.I)
ADDRESS = re.compile(
    r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?!\d|\.\d)"
    r"|(?<![\w:])(?:[0-9a-f]{0,4}:){2,7}(?:(?:\d{1,3}\.){3}\d{1,3}|[0-9a-f]{0,4})(?!\w|:\w)", re.I)
EXAMPLES = tuple(map(ipaddress.ip_network, (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32",
)))


@lru_cache(maxsize=4096)
def sensitive_address(value, path):
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False
    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped
    if address.is_loopback or address.is_unspecified or any(address in net for net in EXAMPLES):
        return False
    # Exact fixtures for branch overlap, invalid filters and isolated namespace tests.
    if path == "crates/radix-store/src/tests.rs" and address.packed in (
            bytes([192, 168, 10, 0]), bytes([192, 168, 10, 5])):
        return False
    if path.startswith(("tests/", "crates/")) and address.version == 6 and (
            int(address) in {2, 3} or address == ipaddress.ip_address((0xfe80 << 112) + 1)):
        return False
    if path == "crates/radix-store/src/diagnostics.rs" and int(address) == 0xffffffff:
        return False
    if path == "crates/radix-server/src/config.rs" and int(address) == 0xe0000001:
        return False
    # X.509 common name OID, not an IPv4 literal.
    return not (path == "crates/radix-server/assets/console/enroll.js"
                and address.packed == bytes([2, 5, 4, 3]))


def findings(text, path):
    # The anonymous outer identity is a fixed product example, not a user's mailbox.
    if path in {"crates/radix-server/src/console/pages/changes.rs",
                "crates/radix-server/assets/console/enroll.js"}:
        text = text.replace("anonymous@" + "radix." + "local", "")
    patterns = RULES
    if path.startswith("docs/field-evidence/"):
        patterns = {**RULES, "field-identifier": FIELD_ID}
    for name, pattern in patterns.items():
        for match in pattern.finditer(text):
            if name == "credential" and match[1] in SYNTHETIC_CREDENTIALS.get(path, ()):
                continue
            yield text.count("\n", 0, match.start()) + 1, name
    for match in EMAIL.finditer(text):
        domain = match[1].lower()
        if not (match[0] == "git@" + "github.com" or domain == "users.noreply.github.com"
                or domain in {"example.com", "example.org", "example.net"}
                or domain.endswith((".test", ".example", ".invalid"))):
            yield text.count("\n", 0, match.start()) + 1, "email"
    for match in MAC.finditer(text):
        if not match[0].lower().replace("-", ":").startswith("02:00:00:00:00:"):
            yield text.count("\n", 0, match.start()) + 1, "hardware-address"
    for match in ADDRESS.finditer(text):
        if sensitive_address(match[0], path):
            yield text.count("\n", 0, match.start()) + 1, "network-address"
