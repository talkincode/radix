"""Check EAP-TLS key agreement and denial using the Linux eapol_test client."""
import argparse
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

import m1_lab as lab

PORT = 18130


def attempt(root, db, name, version):
    # Both peers present the same outer identity. Force the target version and
    # check Radix's observation, since supplicant builds vary in TLS support.
    v13 = version == "TLS1.3"
    # Keep the enabled versions contiguous for OpenSSL's ClientHello.
    phase = ("tls_disable_tlsv1_0=1 tls_disable_tlsv1_1=1 "
             f"tls_disable_tlsv1_2={int(v13)} tls_disable_tlsv1_3={int(not v13)}")
    config = root / "supplicant.conf"
    config.write_text(f"""network={{
    ssid="radix-lab"
    key_mgmt=WPA-EAP
    eap=TLS
    identity="anonymous"
    ca_cert="{root / 'ca.pem'}"
    domain_match="radix.test"
    client_cert="{root / (name + '.pem')}"
    private_key="{root / (name + '.key')}"
    fragment_size=400
    phase1="{phase}"
}}
""")
    last = db.execute("SELECT coalesce(max(id),0) FROM auth_traces").fetchone()[0]
    before = db.execute("SELECT count(*) FROM grants").fetchone()[0]
    # The supplicant can log key material. Keep its output and command line
    # out of assertion messages, including the TimeoutExpired exception.
    cmd = ["eapol_test", "-c", config, "-a", lab.V4, "-p", str(PORT),
           "-s", lab.KEY.decode(), "-t", "10"]
    if name == "b":
        # Only the rejected peer expects no keys. Otherwise 2.10 masks the
        # Access-Reject status with its final missing-key error.
        cmd.append("-n")
    try:
        result = subprocess.run(cmd, cwd=root, capture_output=True, timeout=15)
    except subprocess.TimeoutExpired:
        raise AssertionError(f"eapol_test {version} timed out") from None

    traces = db.execute("""SELECT decision,tls_version FROM auth_traces
                           WHERE id>? ORDER BY id""", (last,)).fetchall()
    after = db.execute("SELECT count(*) FROM grants").fetchone()[0]
    context = version, name, result.returncode, len(traces), traces[-1:]
    assert len(traces) >= 2 and traces[0][0] == "challenge", context
    if name == "a":
        assert traces[-1] == ("accept", version) and after == before + 1, context
        assert result.returncode == 0 and b"SUCCESS" in result.stdout.splitlines(), context
        assert re.search(rb"(?m)^MPPE keys OK: [1-9]\d*\s+mismatch: 0$", result.stdout), context
        print(f"eapol_test {version} registered A, MPPE key agreement verified")
    else:
        assert traces[-1][0] == "reject_unregistered" and after == before, context
        # eapol_test 2.10 returns -3 (253 on Unix) when it receives Access-Reject.
        assert result.returncode == 253 and b"FAILURE" in result.stdout.splitlines(), context
        print(f"eapol_test {version} unregistered B, Access-Reject verified")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    if os.getenv("RADIX_TEST_PIPE") == "1" or not shutil.which("eapol_test"):
        raise SystemExit("This test requires eapol_test and UDP loopback")
    with tempfile.TemporaryDirectory() as path:
        root = Path(path).resolve()
        lab.fixtures(root)
        with lab.server(args.binary.resolve(), root, [lab.V4], port=PORT,
                        fragment_size=400) as db:
            lab.enroll(root, db)
            for version in ("TLS1.2", "TLS1.3"):
                for name in ("a", "b"):
                    attempt(root, db, name, version)
