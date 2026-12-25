"""M6. Verify least-privilege MCP access and local decisions during an outage."""
import argparse
from contextlib import closing, contextmanager
from copy import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import select
import signal
import sqlite3
import subprocess
import tempfile

import diagnostics
import m1
import m1_lab as lab
import m2
import m3
import management
import recovery


VERSION = "2025-11-25"
QUERY = dict(address=m2.FIRST, limit=10)


class Client:
    def __init__(self, proc, private):
        self.proc = proc
        self.private = private
        self.next_id = 1

    def send(self, line):
        self.proc.stdin.write(line + b"\n")
        self.proc.stdin.flush()

    def receive(self, expected_id):
        # Avoid indefinite waits on missing notification or framing boundaries.
        frame = bytearray()
        while not frame.endswith(b"\n"):
            if not select.select([self.proc.stdout], [], [], 5)[0]:
                raise TimeoutError("Missing MCP reply")
            chunk = os.read(self.proc.stdout.fileno(), 65536)
            assert chunk, "Unexpected EOF from MCP"
            frame.extend(chunk)
            assert len(frame) <= 65536
        assert frame.count(b"\n") == 1 and all(item not in frame for item in self.private)
        reply = json.loads(frame)
        assert reply["jsonrpc"] == "2.0" and reply["id"] == expected_id
        assert ("result" in reply) != ("error" in reply)
        return reply

    def request(self, method, params, *, error=None, before_lf=None):
        ident = self.next_id
        self.next_id += 1
        frame = json.dumps(dict(jsonrpc="2.0", id=ident, method=method, params=params)).encode()
        if before_lf is not None:
            self.proc.stdin.write(frame)
            self.proc.stdin.flush()
            before_lf()
            assert not select.select([self.proc.stdout], [], [], 0)[0], "Reply before frame terminator"
            frame = b""
        self.send(frame)
        reply = self.receive(ident)
        if error is not None:
            assert reply["error"]["code"] == error
            return
        return reply["result"]

    def initialize(self):
        info = self.request("initialize", dict(protocolVersion=VERSION, capabilities={},
                                               clientInfo=dict(name="radix-lab", version="1")))
        assert info["protocolVersion"] == VERSION and set(info["capabilities"]) == {"tools"}
        self.request("tools/call", dict(name="audit_search", arguments=QUERY), error=-32002)
        self.send(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')
        tool, nas_tool = self.request("tools/list", {})["tools"]
        assert tool["name"] == "audit_search" and tool["annotations"]["readOnlyHint"] is True
        assert set(tool["inputSchema"]["required"]) == {"address", "limit"}
        assert nas_tool["name"] == "nas_policy_inspect"
        assert nas_tool["annotations"] == {"readOnlyHint": True, "openWorldHint": False}
        assert set(nas_tool["inputSchema"]["required"]) == {"device", "limit"}
        assert nas_tool["inputSchema"]["properties"]["history_offset"] == {
            "type": "integer", "minimum": 0, "maximum": 1000000}
        assert nas_tool["inputSchema"]["additionalProperties"] is False

    def search(self, address=m2.FIRST, *, denied=False, limit=10, before_lf=None):
        args = dict(address=address, limit=limit)
        result = self.request("tools/call", dict(name="audit_search", arguments=args),
                              before_lf=before_lf)
        assert set(result) == {"content", "isError"} and result["isError"] is denied
        item, = result["content"]
        assert set(item) == {"type", "text"} and item["type"] == "text"
        if denied:
            assert "trace_id" not in json.dumps(result)
            return item["text"]
        rows = json.loads(item["text"])
        assert isinstance(rows, list)
        assert all(type(row[k]) is bool for row in rows for k in ("closed", "revoked"))
        return rows

    def interrupt(self):
        self.proc.kill()
        assert self.proc.wait(timeout=5) == -signal.SIGKILL

    def inspect(self, device, *, nas=None, limit=100, error=None, history_offset=None):
        args = dict(device=device, limit=limit)
        if nas is not None:
            args["nas"] = nas
        if history_offset is not None:
            args["history_offset"] = history_offset
        result = self.request("tools/call", dict(name="nas_policy_inspect", arguments=args), error=error)
        if error is not None:
            return None
        assert set(result) == {"content", "isError"} and result["isError"] is False, result
        item, = result["content"]
        return json.loads(item["text"])

    def raw_call(self, arguments, name="nas_policy_inspect"):
        ident = self.next_id
        self.next_id += 1
        frame = ('{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":"%s","arguments":%s}}'
                 % (ident, name, arguments)).encode()
        self.send(frame)
        return self.receive(ident)


def command(test, path):
    return [test.binary, "mcp-stdio", "--database", test.path, "--token-file", path]


def token_file(test, token):
    with tempfile.NamedTemporaryFile(dir=test.root, suffix=".token", delete=False) as out:
        out.write(token.hex().encode() + b"\n")
        return Path(out.name)


def private_credentials(test):
    path = token_file(test, m3.VIEWER)
    link = test.root / "linked.token"
    link.symlink_to(path)
    for source, mode in ((path, 0o644), (link, 0o600)):
        path.chmod(mode)
        out = subprocess.run(command(test, source), input=b"", capture_output=True, timeout=5)
        assert out.returncode == 1 and not out.stdout
        assert all(item not in out.stderr for item in test.private)


def session(test, token=m3.VIEWER):
    return file_session(test, token_file(test, token))


@contextmanager
def file_session(test, path):
    args = command(test, path)
    with subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as proc:
        try:
            client = Client(proc, test.private)
            client.initialize()
            yield client
            if proc.returncode is None:
                proc.stdin.close()
                assert proc.wait(timeout=5) == 0
            assert not proc.stdout.read()
            errors = proc.stderr.read()
            assert all(item not in errors for item in test.private)
        finally:
            if proc.poll() is None:
                proc.kill()


def check_access(test, db, reader, event, change):
    before = management.snapshot(db)
    version = db.execute("PRAGMA data_version").fetchone()
    for address in (m2.FIRST, m2.V4_HOST, m2.PREFIX):
        assert reader.search(address) == [event]
    assert reader.search("198.51.100.1") == []
    denials = set()
    for token in (m3.ADMIN, m3.DISABLED, test.unknown):
        with session(test, token) as other:
            denials.add(other.search(denied=True))
            denials.add(other.search("198.51.100.1", denied=True))
    assert len(denials) == 1

    # Oversized input must discard the whole line, including any valid suffix.
    valid = b'{"jsonrpc":"2.0","id":99,"method":"tools/list","params":{}}'
    for bad in (b'{"jsonrpc":', b" " * 17000 + valid):
        reader.send(bad)
        assert reader.receive(None)["error"]["code"] == -32700
    reader.request("policy/set", change, error=-32601)
    reader.request("tools/call", dict(name="policy_set", arguments=change), error=-32602)
    reader.request("tools/call", dict(name="policy_get", arguments=dict(device=m3.DEVICE)),
                   error=-32602)
    reader.request("tools/call", dict(name="policy_get", arguments=QUERY), error=-32602)
    for invalid in (dict(QUERY, limit=101), dict(QUERY, limit=0), dict(QUERY, role="admin"),
                    dict(QUERY, address="2001:db8::1/64"), dict(address=m2.FIRST)):
        reader.request("tools/call", dict(name="audit_search", arguments=invalid), error=-32602)
    assert reader.search(limit=1) == [event]
    assert db.execute("PRAGMA data_version").fetchone() == version
    assert management.snapshot(db) == before

    # The same MCP process must recheck its role on every call.
    for enabled, role in ((0, "viewer"), (1, "admin"), (1, "viewer")):
        with db:
            db.execute("UPDATE local_operators SET enabled=?,role=? WHERE id='reader'",
                       (enabled, role))
        if enabled and role == "viewer":
            assert reader.search() == [event]
        else:
            assert reader.search(denied=True) in denials
    assert management.snapshot(db) == before


def restore_reader(isolated, db, stale, credential, event, denial):
    """Both backups contain the revocation. Only the reader digest changed."""
    expected = recovery.checkpoint(db)
    latest = isolated.root / "after-rotation.db"
    recovery.backup(db, latest)
    restored = copy(isolated)
    restored.path = isolated.root / "restored-reader.db"
    assert not recovery.restore(stale, restored.path, expected)
    assert not restored.path.exists()
    assert recovery.restore(latest, restored.path, expected)
    with session(restored) as old, session(restored, m3.ADMIN) as admin:
        assert old.search(denied=True) == admin.search(denied=True) == denial
    with file_session(restored, credential) as current:
        for address in (m2.FIRST, m2.V4_HOST):
            assert current.search(address) == [event]
    with closing(sqlite3.connect(restored.path.as_uri() + "?mode=ro", uri=True)) as check:
        assert recovery.checkpoint(check) == expected
    print("Pre-rotation backup refused. Restored MCP reader accepted only the new viewer token.")


def rotate_viewer(isolated, credential, running, event, denial):
    """Rotate only the recovered reader copy. Its original process stays up."""
    replacement = secrets.token_bytes(32)
    isolated.private.append(replacement.hex().encode())
    update = """UPDATE local_operators SET token_hash=?
                WHERE id='reader' AND token_hash=? AND role='viewer' AND enabled=1"""
    digests = (hashlib.sha256(replacement).digest(), hashlib.sha256(m3.VIEWER).digest())
    with closing(sqlite3.connect(isolated.path.as_uri() + "?mode=rw", uri=True)) as db:
        before = management.snapshot(db)
        # Simulate an interrupted rotation after file replacement. The original
        # reader retains its startup token. A new process cannot use the file yet.
        token_file(isolated, replacement).replace(credential)
        changed = db.execute(update, digests)
        assert changed.rowcount == 1
        db.rollback()
        with file_session(isolated, credential) as early:
            assert early.search(denied=True) == denial
        assert running.search() == [event]
        prior_backup = isolated.root / "before-rotation.db"
        recovery.backup(db, prior_backup)
        with db:
            changed = db.execute(update, digests)
            assert changed.rowcount == 1

        # The old process must neither serve cached rows nor silently reload.
        for address in (m2.FIRST, m2.V4_HOST, "198.51.100.1"):
            assert running.search(address, denied=True) == denial
        with session(isolated) as stale, session(isolated, m3.ADMIN) as admin:
            assert stale.search(denied=True) == admin.search(denied=True) == denial
        with file_session(isolated, credential) as restarted:
            for address in (m2.FIRST, m2.V4_HOST):
                assert restarted.search(address) == [event]
        restore_reader(isolated, db, prior_backup, credential, event, denial)
        assert management.snapshot(db) == before
    print("Recovered MCP viewer rotation, rollback and restart passed")


@contextmanager
def storage_outage(test, db, event):
    # Only the optional reader sees the disposable copy. Never move the live database.
    isolated = copy(test)
    isolated.path = test.root / "reader-only" / "snapshot.db"
    credential = token_file(isolated, m3.VIEWER)
    with file_session(isolated, credential) as reader:
        error = reader.search(denied=True)
        assert not isolated.path.exists()
        with session(test, test.unknown) as other:
            assert error == other.search(denied=True)
        isolated.path.parent.mkdir()
        recovery.backup(db, isolated.path)
        assert reader.search() == [event]
        # Remove access to the entire closed snapshot, including WAL sidecars.
        isolated.path.parent.rename(test.root / "offline")
        assert reader.search(denied=True) == error
        assert not isolated.path.exists()
        yield reader, isolated.path
        source = recovery.bindings(db)
        rotate_viewer(isolated, credential, reader, event, error)
        assert recovery.bindings(db) == source


def pending_search(test, db, send, grant, event):
    first, last = test.ips[0], test.ips[-1]
    shared = (m2.FIRST, m2.V4_HOST)

    def set_enabled(enabled):
        update = db.execute("UPDATE local_operators SET enabled=? WHERE id='reader' AND role='viewer'",
                            (enabled,))
        assert update.rowcount == 1

    def disable():
        with db:
            set_enabled(0)

    with session(test) as reader, session(test, m3.ADMIN) as admin:
        denial = admin.search(denied=True)
        before = recovery.checkpoint(db)
        with db:
            set_enabled(0)
            assert reader.search() == [event]
            db.rollback()
        assert recovery.checkpoint(db) == before
        assert reader.search(denied=True, before_lf=disable) == denial
        assert reader.search("198.51.100.1", denied=True) == denial
        test.post(last, management.SEARCH, QUERY, token=m3.VIEWER, expected=403)
        assert test.post(last, management.SEARCH, QUERY) == [dict(event, nas_id="lab")]
        with db:
            set_enabled(1)
        assert reader.search() == [event]

        other = m1.authenticate(test.root, db, first, "TLS1.3", cert="b", expected_vlan=20)
        test.private.append(other)
        current = diagnostics.event(db, other, "lab", event["family"], 20, "TLS1.3")
        del current["nas_id"]
        start = m2.request(m2.START, other, addresses=shared)

        def replace():
            # Fail the first Start after it has begun replacing A, then retry the same packet.
            m2.fail_then_retry(db, send, start, "INSERT ON session_addresses")

        protected = management.snapshot(db)
        assert reader.search(m2.PREFIX, limit=1, before_lf=replace) == [current]
        rows = [current, dict(event, closed=True)]
        for status in (m2.STOP, m2.START, m2.INTERIM):
            m2.acknowledge(send, m2.request(status, grant, addresses=(m2.ROTATED,)))
            m2.owners(db, ("lab", other))
            m2.addresses(db, grant, *shared, expired=True)
            m2.addresses(db, other, *shared)
        assert management.snapshot(db) == protected
        before = recovery.checkpoint(db)
        assert reader.search(m2.ROTATED) == []
        for address in (*shared, m2.PREFIX):
            assert reader.search(address) == rows
            assert admin.search(address, denied=True) == denial
            query = dict(address=address, limit=10)
            assert test.post(last, management.SEARCH, query, token=m3.VIEWER) == [
                dict(row, nas_id="lab") for row in rows]
    with session(test) as restarted:
        assert restarted.search() == rows
        assert restarted.search(m2.V4_HOST, limit=1) == [current]
    assert recovery.checkpoint(db) == before
    print("Pending MCP searches rechecked viewer access and returned B after session reuse.", test.ips)


def exercise(binary, root, ips):
    management.fixtures(root)
    m1.build_peer(root)
    test = management.Management(binary, root, ips)
    with lab.server(test.driver, root, ips, fragment_size=300) as db:
        m3.enroll(root, db)

    first, last = ips[0], ips[-1]
    with test.service() as db, m2.accounting(first) as send:
        grant = m1.authenticate(root, db, first, "TLS1.3")
        test.private.extend((grant, b"198.51.100.1", b"2001:db8::1/64"))
        m2.acknowledge(send, m2.request(m2.START, grant, addresses=(m2.FIRST, m2.V4_HOST)))
        family = 6 if first == lab.V6 else 4
        event = diagnostics.event(db, grant, "lab", family, 10, "TLS1.3")
        del event["nas_id"]
        change = dict(device=m3.DEVICE, expected_version=1, vlan=30)
        private_credentials(test)
        with session(test) as reader:
            check_access(test, db, reader, event, change)
            # Kill only our MCP child between protected success and the final EAP ACK.
            m1.authenticate(root, db, last, "TLS1.3", before_ack=reader.interrupt)

        # Keep the primary adapter stopped and give a second reader no storage.
        with storage_outage(test, db, event) as (isolated, path):
            key = dict(device=m3.DEVICE)
            assert test.post(last, management.GET, key) == dict(vlan=10, policy_version=1)
            test.post(last, management.SET, change, token=m3.VIEWER, expected=403)
            assert test.post(last, management.SET, change) == dict(vlan=30, policy_version=2)
            assert test.post(last, management.GET, key) == dict(vlan=30, policy_version=2)
            assert db.execute("""SELECT actor,action,target_id FROM audit_logs
                                 ORDER BY id DESC LIMIT 1""").fetchone() == (
                "owner", "policy_set", m3.DEVICE)
            m1.authenticate(root, db, first, "TLS1.3", expected_vlan=30)
            m3.revoke(binary, test.path, expected=2)
            for ip in ips:
                m1.authenticate(root, db, ip, "TLS1.3", expected="reject_revoked")
                m1.authenticate(root, db, ip, "TLS1.3", cert="b", expected_vlan=20)
            event["revoked"] = True
            isolated.search(denied=True)
            path.parent.mkdir()
            recovery.backup(db, path)
            assert isolated.search() == [event]
        with session(test) as reader:
            assert reader.search() == [event]
        m2.owners(db, ("lab", grant))
        pending_search(test, db, send, grant, event)
    print("Read-only MCP, role changes, independent policy approval and outage recovery passed", ips)


def nas_cli(binary, path, *args, token=m3.ADMIN):
    result = subprocess.run([binary, *map(str, args), "--database", path],
                            input=token.hex().encode() + b"\n", capture_output=True, timeout=10)
    assert result.returncode == 0, (args, result.stderr)
    return json.loads(result.stdout)


def stored(path):
    with closing(sqlite3.connect(path)) as db:
        return {
            table: db.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
            for table in ("nas_device_policies", "nas_policy_history", "device_policies", "audit_logs")
        }


def nas_policy_inspection(binary, root, ips):
    """Read-only MCP inspection of per-NAS VLAN overrides and their immutable history."""
    management.fixtures(root)
    m1.build_peer(root)
    test = management.Management(binary, root, ips)
    with lab.server(test.driver, root, ips, fragment_size=300) as db:
        m3.enroll(root, db)
    path = test.path
    device = m3.DEVICE
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("INSERT INTO nas_devices(id, enabled) VALUES ('branch-b', 1)")

    # Viewer and admin tokens both inspect; results match the local read-only CLI.
    nas_cli(binary, path, "nas-policy-set", "--nas", "lab", "--device", device,
            "--expected-version", "0", "--vlan", "120")
    nas_cli(binary, path, "nas-policy-set", "--nas", "lab", "--device", device,
            "--expected-version", "1", "--vlan", "130")
    nas_cli(binary, path, "nas-policy-clear", "--nas", "lab", "--device", device,
            "--expected-version", "2")
    nas_cli(binary, path, "nas-policy-set", "--nas", "lab", "--device", device,
            "--expected-version", "0", "--vlan", "150")
    nas_cli(binary, path, "nas-policy-set", "--nas", "branch-b", "--device", device,
            "--expected-version", "0", "--vlan", "220")
    before = stored(path)
    # Administrator credentials are refused by MCP, as for audit_search.
    with session(test, m3.ADMIN) as admin:
        denied = admin.request("tools/call", dict(name="nas_policy_inspect",
                                                 arguments=dict(device=device, limit=10)))
        assert denied["isError"] is True and "branch-b" not in json.dumps(denied), denied
    for token in (m3.VIEWER,):
        with session(test, token) as reader:
            report = reader.inspect(device)
            assert "device" not in report and report["nas_filter"] is None
            assert report["truncated"] is False
            assert {row["nas_id"]: row["override"] for row in report["nas"]} == {
                "branch-b": {"vlan": 220, "policy_version": 1},
                "lab": {"vlan": 150, "policy_version": 3},
            }, report
            states = [(h["nas_id"], h["policy_version"], h["vlan"], h["state"]) for h in report["history"]]
            assert states == [
                ("branch-b", 1, 220, "active"), ("lab", 3, 150, "active"),
                ("lab", 2, 130, "cleared"), ("lab", 1, 120, "superseded"),
            ], states
            cli = nas_cli(binary, path, "nas-policy-list", "--device", device, token=m3.VIEWER)
            assert cli["nas"] == report["nas"] and cli["history"] == report["history"]
            assert report["history_offset"] == 0 and report["history_truncated"] is False
            # History pages skip newer revisions and report older ones.
            paged = [reader.inspect(device, limit=2, history_offset=offset) for offset in (0, 2)]
            assert [p["history_offset"] for p in paged] == [0, 2]
            assert [p["history_truncated"] for p in paged] == [True, False]
            assert paged[0]["history"] + paged[1]["history"] == report["history"]
            beyond = reader.inspect(device, history_offset=1000000)
            assert beyond["history"] == [] and beyond["history_truncated"] is False
            filtered = reader.inspect(device, nas="branch")
            assert filtered["nas_filter"] == "branch"
            assert [row["nas_id"] for row in filtered["nas"]] == ["branch-b"]
            assert [h["nas_id"] for h in filtered["history"]] == ["branch-b"]
            # Existing audit_search stays available and unchanged in the same session.
            # The existing audit_search tool remains callable in the same session.
            probe = reader.request("tools/call", dict(name="audit_search", arguments=QUERY))
            assert set(probe) == {"content", "isError"}, probe

            # Invalid, ambiguous or mutating-looking arguments never reach the store.
            for arguments in (
                '{"device":"%s"}' % device,
                '{"limit":10}',
                '{"device":"%s","limit":0}' % device,
                '{"device":"%s","limit":101}' % device,
                '{"device":"","limit":10}' % (),
                '{"device":"%s","limit":10,"nas":"bad nas"}' % device,
                '{"device":"%s","limit":10,"nas":""}' % device,
                '{"device":"%s","limit":10,"vlan":20}' % device,
                '{"device":"%s","limit":10,"limit":20}' % device,
                '{"device":"%s","device":"other","limit":10}' % device,
                '["%s",10]' % device,
                '{"device":"%s","limit":10,"address":"::1"}' % device,
                '{"device":"%s","limit":10,"history_offset":-1}' % device,
                '{"device":"%s","limit":10,"history_offset":"1"}' % device,
                '{"device":"%s","limit":10,"history_offset":1.5}' % device,
                '{"device":"%s","limit":10,"history_offset":1000001}' % device,
            ):
                reply = reader.raw_call(arguments)
                assert reply.get("error", {}).get("code") == -32602, (arguments, reply)
            reply = reader.raw_call('{"address":"::1","limit":10,"device":"%s"}' % device,
                                    name="audit_search")
            assert reply.get("error", {}).get("code") == -32602, reply
    assert stored(path) == before

    # More than 100 registered NAS devices remain reachable through the NAS filter.
    with closing(sqlite3.connect(path)) as db, db:
        db.executemany("INSERT INTO nas_devices(id, enabled) VALUES (?, 1)",
                       [(f"site-{i:03d}",) for i in range(120)])
    with session(test) as reader:
        report = reader.inspect(device)
        assert report["truncated"] is True and len(report["nas"]) == 100
        assert "site-119" not in {row["nas_id"] for row in report["nas"]}
        reached = reader.inspect(device, nas="site-119", limit=5)
        assert [row["nas_id"] for row in reached["nas"]] == ["site-119"]
        assert reached["truncated"] is False and reached["history"] == []

    # A disabled viewer token cannot inspect overrides.
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE local_operators SET enabled=0 WHERE role='viewer'")
    with session(test) as reader:
        result = reader.request("tools/call", dict(name="nas_policy_inspect",
                                                   arguments=dict(device=device, limit=10)))
        assert result["isError"] is True and "branch-b" not in json.dumps(result), result
    print("Read-only MCP per-NAS override inspection, history, filtering and roles passed", ips)


def nas_scoped_audit(binary, root, ips):
    """Read-only MCP audit_search scoped to one exact NAS ID across overlapping branch addresses."""
    management.fixtures(root)
    m1.build_peer(root)
    test = management.Management(binary, root, ips)
    with lab.server(test.driver, root, ips, fragment_size=300) as db:
        m3.enroll(root, db)
    path = test.path
    ip = ips[0]
    family = 6 if ip == lab.V6 else 4
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("INSERT INTO nas_devices(id, enabled) VALUES ('branch-b', 1)")
        cert_id = db.execute(
            "SELECT id FROM certificates WHERE device_id=? LIMIT 1", (m3.DEVICE,)
        ).fetchone()[0]
        vlans = {}
        for nas, vlan in (("lab", 120), ("branch-b", 220)):
            trace = db.execute(
                """INSERT INTO auth_traces(nas_id,family,identifier,decision,eap,framed_count,
                       tls_version,tls_group,mode,transport)
                   VALUES (?,?,79,'accept',1,0,'TLS1.3','X25519','preferred','udp')""",
                (nas, family),
            ).lastrowid
            grant = f"grant-mcp-{nas}"
            db.execute(
                """INSERT INTO grants(id,nas_id,cert_id,trace_id,policy_version,vlan_id,issued_at)
                   VALUES (?,?,?,?,1,?,unixepoch())""",
                (grant, nas, cert_id, str(trace), vlan),
            )
            db.execute(
                "INSERT INTO session_addresses VALUES (?,4,?,32,'acct',100,100,NULL)",
                (grant, ipaddress.IPv4Address(m2.V4_HOST).packed),
            )
            db.execute(
                "INSERT INTO session_addresses VALUES (?,6,?,128,'acct',100,100,NULL)",
                (grant, ipaddress.IPv6Address(m2.FIRST).packed),
            )
            vlans[nas] = vlan
    before = stored(path)

    def scoped(reader, address, nas_id=None, *, limit=10, denied=False):
        args = dict(address=address, limit=limit)
        if nas_id is not None:
            args["nas_id"] = nas_id
        result = reader.request("tools/call", dict(name="audit_search", arguments=args))
        assert set(result) == {"content", "isError"} and result["isError"] is denied, result
        item, = result["content"]
        if denied:
            assert "trace_id" not in json.dumps(result)
            return item["text"]
        rows = json.loads(item["text"])
        assert all("nas_id" not in row for row in rows), rows
        return rows

    with session(test) as reader:
        tool = reader.request("tools/list", {})["tools"][0]
        assert tool["name"] == "audit_search"
        assert tool["inputSchema"]["properties"]["nas_id"] == {
            "type": "string", "minLength": 1, "maxLength": 64}
        assert set(tool["inputSchema"]["required"]) == {"address", "limit"}
        for address in (m2.V4_HOST, m2.FIRST):
            both = scoped(reader, address)
            assert sorted(row["vlan"] for row in both) == [120, 220], both
            assert scoped(reader, address) == reader.search(address)
            for nas in ("lab", "branch-b"):
                rows = scoped(reader, address, nas)
                assert [row["vlan"] for row in rows] == [vlans[nas]], (nas, rows)
                assert [row["trace_id"] for row in rows] == [
                    row["trace_id"] for row in both if row["vlan"] == vlans[nas]]
            assert scoped(reader, address, "missing-nas") == []
            # The limit applies after NAS scoping.
            assert len(scoped(reader, address, "lab", limit=1)) == 1
        # The local CLI with the same --nas scope agrees on trace IDs (the CLI also names the NAS).
        for nas in ("lab", "branch-b"):
            result = subprocess.run(
                [binary, "audit-search", "--database", path, "--address", m2.V4_HOST,
                 "--limit", "10", "--nas", nas],
                input=m3.VIEWER.hex().encode() + b"\n", capture_output=True, timeout=5)
            assert result.returncode == 0, result.stderr
            https = json.loads(result.stdout)
            assert [row["nas_id"] for row in https] == [nas]
            assert [row["trace_id"] for row in https] == [
                row["trace_id"] for row in scoped(reader, m2.V4_HOST, nas)]
        for arguments in (
            '{"address":"192.0.2.10","limit":10,"nas_id":""}',
            '{"address":"192.0.2.10","limit":10,"nas_id":"bad nas"}',
            '{"address":"192.0.2.10","limit":10,"nas_id":5}',
            '{"address":"192.0.2.10","limit":10,"nas_id":"%s"}' % ("x" * 65),
            '{"address":"192.0.2.10","limit":10,"nas_id":"lab","nas_id":"branch-b"}',
            '{"address":"192.0.2.10","limit":10,"nas":"lab"}',
            '{"address":"192.0.2.10","nas_id":"lab"}',
        ):
            reply = reader.raw_call(arguments, name="audit_search")
            assert reply.get("error", {}).get("code") == -32602, (arguments, reply)

    # Administrator and unknown credentials stay refused, with or without a NAS scope.
    for token in (m3.ADMIN, secrets.token_bytes(32)):
        with session(test, token) as other:
            denial = scoped(other, m2.V4_HOST, denied=True)
            assert scoped(other, m2.V4_HOST, "lab", denied=True) == denial
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE local_operators SET enabled=0 WHERE role='viewer'")
    with session(test) as reader:
        denial = scoped(reader, m2.V4_HOST, denied=True)
        assert scoped(reader, m2.V4_HOST, "branch-b", denied=True) == denial
    assert stored(path) == before
    print("Read-only MCP NAS-scoped audit search, validation and roles passed", ips)


def audit_search_paging(binary, root, ips):
    """Read-only MCP audit_search offset paging beyond 100 matching traces with optional NAS scope."""
    management.fixtures(root)
    m1.build_peer(root)
    test = management.Management(binary, root, ips)
    with lab.server(test.driver, root, ips, fragment_size=300) as db:
        m3.enroll(root, db)
    path = test.path
    family = 6 if ips[0] == lab.V6 else 4
    expected_all, expected_b = [], []
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("INSERT INTO nas_devices(id, enabled) VALUES ('branch-b', 1)")
        cert_id = db.execute(
            "SELECT id FROM certificates WHERE device_id=? LIMIT 1", (m3.DEVICE,)
        ).fetchone()[0]
        for idx in range(1, 108):
            nas = "lab" if idx % 2 == 1 else "branch-b"
            vlan = 115 if nas == "lab" else 215
            trace_id = db.execute(
                """INSERT INTO auth_traces(nas_id,family,identifier,decision,eap,framed_count,
                       tls_version,tls_group,mode,transport)
                   VALUES (?,?,78,'accept',1,0,'TLS1.3','X25519','preferred','udp')""",
                (nas, family),
            ).lastrowid
            grant = f"grant-mcp-page-{idx}"
            db.execute(
                """INSERT INTO grants(id,nas_id,cert_id,trace_id,policy_version,vlan_id,issued_at)
                   VALUES (?,?,?,?,1,?,unixepoch())""",
                (grant, nas, cert_id, str(trace_id), vlan),
            )
            db.execute(
                "INSERT INTO session_addresses VALUES (?,4,?,32,'acct',100,100,NULL)",
                (grant, ipaddress.IPv4Address(m2.V4_HOST).packed),
            )
            db.execute(
                "INSERT INTO session_addresses VALUES (?,6,?,128,'acct',100,100,NULL)",
                (grant, ipaddress.IPv6Address(m2.FIRST).packed),
            )
            expected_all.append(trace_id)
            if nas == "branch-b":
                expected_b.append(trace_id)
    expected_all.reverse()
    expected_b.reverse()
    before = stored(path)

    def paged(reader, address, *, limit=100, offset=None, nas_id=None, denied=False):
        args = dict(address=address, limit=limit)
        if offset is not None:
            args["offset"] = offset
        if nas_id is not None:
            args["nas_id"] = nas_id
        result = reader.request("tools/call", dict(name="audit_search", arguments=args))
        assert set(result) == {"content", "isError"} and result["isError"] is denied, result
        item, = result["content"]
        if denied:
            assert "trace_id" not in json.dumps(result)
            return item["text"]
        rows = json.loads(item["text"])
        assert all("nas_id" not in row for row in rows), rows
        return rows

    with session(test) as reader:
        tool = reader.request("tools/list", {})["tools"][0]
        assert tool["name"] == "audit_search"
        assert tool["inputSchema"]["properties"]["offset"] == {
            "type": "integer", "minimum": 0, "maximum": 1000000}
        assert set(tool["inputSchema"]["required"]) == {"address", "limit"}
        for address in (m2.V4_HOST, m2.FIRST):
            p1 = paged(reader, address, limit=100, offset=0)
            p2 = paged(reader, address, limit=100, offset=100)
            assert p1 == paged(reader, address, limit=100)
            assert [r["trace_id"] for r in p1 + p2] == expected_all
            assert paged(reader, address, limit=10, offset=107) == []
            sb1 = paged(reader, address, limit=30, offset=0, nas_id="branch-b")
            sb2 = paged(reader, address, limit=30, offset=30, nas_id="branch-b")
            assert len(sb1) == 30 and len(sb2) == len(expected_b) - 30
            assert [r["trace_id"] for r in sb1 + sb2] == expected_b
            cli = subprocess.run(
                [binary, "audit-search", "--database", path, "--address", address,
                 "--limit", "30", "--offset", "30", "--nas", "branch-b"],
                input=m3.VIEWER.hex().encode() + b"\n", capture_output=True, timeout=5)
            assert cli.returncode == 0, cli.stderr
            assert [r["trace_id"] for r in json.loads(cli.stdout)] == [r["trace_id"] for r in sb2]
        for arguments in (
            '{"address":"192.0.2.10","limit":10,"offset":-1}',
            '{"address":"192.0.2.10","limit":10,"offset":1000001}',
            '{"address":"192.0.2.10","limit":10,"offset":"10"}',
            '{"address":"192.0.2.10","limit":10,"offset":1.5}',
            '{"address":"192.0.2.10","limit":10,"offset":0,"offset":1}',
            '{"address":"192.0.2.10","limit":10,"history_offset":1}',
        ):
            reply = reader.raw_call(arguments, name="audit_search")
            assert reply.get("error", {}).get("code") == -32602, (arguments, reply)
    for token in (m3.ADMIN, secrets.token_bytes(32)):
        with session(test, token) as other:
            paged(other, m2.V4_HOST, limit=10, offset=100, denied=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("UPDATE local_operators SET enabled=0 WHERE role='viewer'")
    with session(test) as reader:
        paged(reader, m2.V4_HOST, limit=10, offset=100, denied=True)
    assert stored(path) == before
    print("Read-only MCP audit_search offset paging, validation and roles passed", ips)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__:
        raise SystemExit("Assertions required")
    print("Test transport:", "stdio plus TLS and EAP pipes (no socket evidence)" if m1.PIPE
          else "stdio plus HTTPS and UDP loopback")
    for stack in m1.STACKS:
        with tempfile.TemporaryDirectory() as directory:
            exercise(args.binary.resolve(), Path(directory), stack)
        with tempfile.TemporaryDirectory() as directory:
            nas_policy_inspection(args.binary.resolve(), Path(directory), stack)
        with tempfile.TemporaryDirectory() as directory:
            nas_scoped_audit(args.binary.resolve(), Path(directory), stack)
        with tempfile.TemporaryDirectory() as directory:
            audit_search_paging(args.binary.resolve(), Path(directory), stack)
    print("NAS enforcement and endpoint access remain unknown")
