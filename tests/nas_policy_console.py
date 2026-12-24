"""M4 and A05. Manage per-NAS VLAN overrides from the browser console."""
import argparse
import ipaddress
import json
from pathlib import Path
import re
import tempfile

import console
import m1
import m1_lab as lab
import m2
import m3
import operator_console as oc

REVIEW = "/console/policies/nas/review"
APPLY = "/console/policies/apply"
VIEWER_PASSWORD = "fixture-nas viewer cobalt harbor stone 31"
PAGE = f"/console/policies?device={m3.DEVICE}"


def overrides(db):
    return db.execute(
        "SELECT nas_id, vlan_id, policy_version FROM nas_device_policies ORDER BY nas_id"
    ).fetchall()


def audit(db, action):
    return db.execute(
        "SELECT actor, target_id, reason FROM audit_logs WHERE action=? ORDER BY id", (action,)
    ).fetchall()


def nas_row(page, nas):
    # Only the overrides table; the history table below repeats NAS IDs.
    for heading in ("Per-NAS override history", "按 NAS 覆盖策略历史"):
        page = page.split(heading)[0]
    rows = [row for row in re.findall(r"<tr[ >].*?</tr>", page, re.S) if f"<code>{nas}</code>" in row]
    assert len(rows) == 1, (nas, len(rows))
    return rows[0]


def review(client, *, expect=200, **fields):
    return client.post(REVIEW, expect=expect, **fields)


def confirm(client, *, expect=200, **fields):
    _, body = review(client, **fields)
    confirmation = console.field(body, "confirmation")
    reply, applied = client.apply("policies", confirmation, expect=expect)
    return confirmation, reply, applied, body


def exercise(fixture):
    fixture.initialize()
    branch = ["127.0.0.2"] if fixture.ips == [lab.V4] else ["::2"] if fixture.ips == [lab.V6] else ["127.0.0.2", "::2"]
    config = fixture.root / "radix.toml"
    config.write_text(config.read_text() + f"""
[[nas]]
id = "branch-b"
enabled = true
endpoints = {json.dumps(branch)}
secret_env = "RADIX_TEST_SECRET"
""")
    ip = fixture.ips[0]
    with fixture.service() as db:
        admin = oc.Client(fixture, ip)
        admin.login(oc.OWNER, oc.OWNER_PASSWORD)
        admin.post("/console/operators/create", username=oc.VIEWER, role="viewer",
                   password=oc.VIEWER_INITIAL, password_confirm=oc.VIEWER_INITIAL)
        viewer = oc.Client(fixture, ip)
        reply, _ = viewer.login(oc.VIEWER, oc.VIEWER_INITIAL)
        assert reply["Location"] == "/console/account"
        viewer.post("/console/account/password", current_password=oc.VIEWER_INITIAL,
                    password=VIEWER_PASSWORD, password_confirm=VIEWER_PASSWORD)
        viewer.login(oc.VIEWER, VIEWER_PASSWORD)

        # Both roles see the registered NASes; only the admin sees change forms.
        _, page = admin.request(PAGE)
        assert "Per-NAS VLAN overrides" in page
        for nas in ("lab", "branch-b"):
            row = nas_row(page, nas)
            assert f'action="{REVIEW}"' in row and 'name="expected_version" value="0"' in row
            assert "Review clear" not in row
        _, read_only = viewer.request(PAGE)
        assert "Per-NAS VLAN overrides" in read_only and f'action="{REVIEW}"' not in read_only
        assert "require the Change policies permission" in read_only

        # Simplified Chinese renders the new panel.
        viewer.request("/console/preferences?locale=zh-CN&theme=system&next=%2Fconsole%2Fpolicies",
                       expect=303)
        _, zh = viewer.request(PAGE)
        assert "按 NAS 覆盖 VLAN" in zh and "Per-NAS VLAN overrides" not in zh

        key = dict(device=m3.DEVICE, nas="lab")
        proposal = dict(key, expected_version=0, vlan=120)
        viewer.post(REVIEW, expect=403, **proposal)
        # CSRF and Origin checks reject forged submissions before any review exists.
        admin.request(REVIEW, form=proposal, expect=403)
        admin.request(REVIEW, form=dict(proposal, csrf="0" * 64), expect=403)
        admin.request(REVIEW, form=dict(proposal, csrf=admin.csrf), origin="https://evil.test", expect=403)
        # Validation errors: malformed NAS, VLAN range, unknown fields and operations.
        for bad in (
            dict(proposal, nas="bad nas"),
            dict(proposal, nas=""),
            dict(proposal, vlan=0),
            dict(proposal, vlan=4095),
            dict(proposal, expected_version=-1),
            dict(proposal, operation="delete"),
            dict(proposal, extra="x"),
            dict(key, expected_version=0, operation="clear"),
        ):
            review(admin, expect=400, **bad)
        review(admin, expect=409, **dict(proposal, nas="missing"))
        review(admin, expect=409, **dict(proposal, expected_version=1))
        assert overrides(db) == []

        # Review, then apply a new override. Live EAP-TLS on "lab" receives VLAN 120.
        _, body = review(admin, **proposal)
        assert "Review per-NAS VLAN override" in body and "Proposed override VLAN" in body
        confirmation = console.field(body, "confirmation")
        viewer.apply("policies", confirmation, expect=403)
        assert overrides(db) == []
        reply, _ = admin.apply("policies", confirmation, expect=303)
        assert reply["Location"].startswith("/console/policies?")
        admin.apply("policies", confirmation, expect=409)
        assert overrides(db) == [("lab", 120, 1)]
        assert audit(db, "nas_policy_set")[-1][1] == f"lab:{m3.DEVICE}"
        fixture.private.append(m1.authenticate(fixture.root, db, ip, "TLS1.3", expected_vlan=120))

        _, page = admin.request(reply["Location"])
        assert "Per-NAS VLAN override committed" in page
        assert "VLAN 120 (revision 1)" in nas_row(page, "lab")
        assert "Review clear" in nas_row(page, "lab") and "Review clear" not in nas_row(page, "branch-b")

        # Duplicate creation and stale revisions conflict at review time.
        review(admin, expect=409, **proposal)
        review(admin, expect=409, **dict(key, expected_version=0 + 2, vlan=125))

        # A review goes stale if the override changes before it is applied.
        stale = console.field(review(admin, **dict(key, expected_version=1, vlan=125))[1], "confirmation")
        confirm(admin, expect=303, **dict(key, expected_version=1, vlan=130))
        admin.apply("policies", stale, expect=409)
        assert overrides(db) == [("lab", 130, 2)]
        fixture.private.append(m1.authenticate(fixture.root, db, ip, "TLS1.3", expected_vlan=130))

        # An independent override on branch-b does not change "lab".
        confirm(admin, expect=303, **dict(device=m3.DEVICE, nas="branch-b", expected_version=0, vlan=220))
        assert overrides(db) == [("branch-b", 220, 1), ("lab", 130, 2)]
        fixture.private.append(m1.authenticate(fixture.root, db, ip, "TLS1.3", expected_vlan=130))

        # Audit failure rolls back the console clear; the reviewed confirmation is consumed
        # and a fresh review succeeds after the failure is removed.
        clear = dict(key, expected_version=2, operation="clear")
        viewer.post(REVIEW, expect=403, **clear)
        pending = console.field(review(admin, **clear)[1], "confirmation")
        with db:
            db.execute(
                """CREATE TRIGGER fail_nas_clear_audit BEFORE INSERT ON audit_logs
                   WHEN NEW.action='nas_policy_cleared'
                   BEGIN SELECT RAISE(ABORT, 'injected'); END"""
            )
        try:
            admin.apply("policies", pending, expect=503)
            assert overrides(db) == [("branch-b", 220, 1), ("lab", 130, 2)]
        finally:
            with db:
                db.execute("DROP TRIGGER fail_nas_clear_audit")
        admin.apply("policies", pending, expect=409)
        _, _, _, body = confirm(admin, expect=303, **clear)
        assert "Review clearing a per-NAS VLAN override" in body
        assert overrides(db) == [("branch-b", 220, 1)]
        assert audit(db, "nas_policy_cleared")[-1][1] == f"lab:{m3.DEVICE}"
        review(admin, expect=409, **clear)
        fixture.private.append(m1.authenticate(fixture.root, db, ip, "TLS1.3", expected_vlan=10))

        # Re-creating after a clear advances monotonically past the cleared history.
        confirm(admin, expect=303, **dict(key, expected_version=0, vlan=150))
        assert overrides(db) == [("branch-b", 220, 1), ("lab", 150, 3)]
        fixture.private.append(m1.authenticate(fixture.root, db, ip, "TLS1.3", expected_vlan=150))

        def history_rows(page):
            section = page[page.index("Per-NAS override history") if "Per-NAS override history" in page
                           else page.index("按 NAS 覆盖策略历史"):]
            return re.findall(r"<tr[ >].*?</tr>", section, re.S)

        def history(page):
            rows = []
            for row in history_rows(page):
                nas = re.search(r"<code>([^<]+)</code>", row)
                if not nas:
                    continue
                cells = [nas.group(0)] + [
                    re.sub(r"<[^>]+>", "", value).strip()
                    for value in re.findall(r'<div class="rx-cell-value">(.*?)</div>', row, re.S)
                ]
                if nas and len(cells) >= 5:
                    rows.append((nas.group(1), cells[2], cells[3], cells[4]))
            return rows

        # Override history lists every recorded revision with its lifecycle state:
        # lab 120 v1 -> 130 v2 -> cleared -> 150 v3, branch-b 220 v1.
        _, page = admin.request(PAGE)
        assert "Per-NAS override history" in page and 'name="nas"' in page
        assert history(page) == [
            ("lab", "3", "150", "Active"), ("branch-b", "1", "220", "Active"),
            ("lab", "2", "130", "Cleared"), ("lab", "1", "120", "Superseded"),
        ], history(page)
        _, zh = viewer.request(PAGE)
        assert "按 NAS 覆盖策略历史" in zh and "已清除" in zh and "已被取代" in zh
        assert ("lab", "2", "130", "已清除") in history(zh), history(zh)
        viewer.request("/console/preferences?locale=en&theme=system&next=%2Fconsole%2Fpolicies", expect=303)

        # Administrators can review restoring an earlier revision from the history.
        # The revision in effect offers no restore; viewers see no Action column.
        def history_row(page, nas, revision):
            rows = [row for row in history_rows(page)
                    if f"<code>{nas}</code>" in row and f'name="restore_version" value="{revision}"' in row]
            return rows

        _, page = admin.request(PAGE)
        assert "Review restore" in page
        assert history_row(page, "lab", 3) == []
        assert len(history_row(page, "lab", 1)) == 1 and len(history_row(page, "lab", 2)) == 1
        assert 'name="expected_version" value="3"' in history_row(page, "lab", 1)[0]
        _, read_only = viewer.request(PAGE)
        assert "Review restore" not in read_only and 'name="restore_version"' not in read_only
        admin.request("/console/preferences?locale=zh-CN&theme=system&next=%2Fconsole%2Fpolicies",
                      expect=303)
        _, zh = admin.request(PAGE)
        assert "审核恢复" in zh and "恢复较早的版本会将其 VLAN 记录为新版本" in zh
        admin.request("/console/preferences?locale=en&theme=system&next=%2Fconsole%2Fpolicies", expect=303)

        restore = dict(key, expected_version=3, restore_version=1, operation="rollback")
        viewer.post(REVIEW, expect=403, **restore)
        admin.request(REVIEW, form=restore, expect=403)
        admin.request(REVIEW, form=dict(restore, csrf="0" * 64), expect=403)
        for bad in (
            dict(key, expected_version=3, operation="rollback"),
            dict(restore, restore_version=0),
            dict(restore, vlan=120),
            dict(key, expected_version=3, vlan=120, restore_version=1),
        ):
            review(admin, expect=400, **bad)
        for conflict in (
            dict(restore, restore_version=3),
            dict(restore, restore_version=9),
            dict(restore, expected_version=2),
            dict(restore, expected_version=0),
        ):
            review(admin, expect=409, **conflict)
        assert overrides(db) == [("branch-b", 220, 1), ("lab", 150, 3)]

        # A restore review goes stale if the override changes before it is applied.
        _, body = review(admin, **restore)
        assert "Review restoring an earlier per-NAS VLAN override" in body
        assert "Restore revision" in body and "Restore override revision" in body
        stale = console.field(body, "confirmation")
        confirm(admin, expect=303, **dict(key, expected_version=3, vlan=155))
        admin.apply("policies", stale, expect=409)
        assert overrides(db) == [("branch-b", 220, 1), ("lab", 155, 4)]

        # Audit failure rolls back the console restore; the confirmation is consumed.
        restore = dict(key, expected_version=4, restore_version=1, operation="rollback")
        pending = console.field(review(admin, **restore)[1], "confirmation")
        with db:
            db.execute(
                """CREATE TRIGGER fail_nas_rollback_audit BEFORE INSERT ON audit_logs
                   WHEN NEW.action='nas_policy_rolled_back'
                   BEGIN SELECT RAISE(ABORT, 'injected'); END"""
            )
        try:
            admin.apply("policies", pending, expect=503)
            assert overrides(db) == [("branch-b", 220, 1), ("lab", 155, 4)]
        finally:
            with db:
                db.execute("DROP TRIGGER fail_nas_rollback_audit")
        admin.apply("policies", pending, expect=409)
        _, reply, _, _ = confirm(admin, expect=303, **restore)
        assert overrides(db) == [("branch-b", 220, 1), ("lab", 120, 5)]
        assert audit(db, "nas_policy_rolled_back")[-1][1:] == (
            f"lab:{m3.DEVICE}", "version=5,restored_from=1,vlan=120")
        _, page = admin.request(reply["Location"])
        assert "Earlier per-NAS VLAN restored as a new revision." in page
        fixture.private.append(m1.authenticate(fixture.root, db, ip, "TLS1.3", expected_vlan=120))
        # branch-b keeps its independent override.
        fixture.private.append(m1.authenticate(fixture.root, db, ip, "TLS1.3", expected_vlan=120))

        # After a clear, the history offers restores that re-create the override (expected 0).
        confirm(admin, expect=303, **dict(key, expected_version=5, operation="clear"))
        assert overrides(db) == [("branch-b", 220, 1)]
        _, page = admin.request(PAGE)
        assert 'name="expected_version" value="0"' in history_row(page, "lab", 2)[0]
        _, reply, _, _ = confirm(
            admin, expect=303, **dict(key, expected_version=0, restore_version=2, operation="rollback"))
        assert overrides(db) == [("branch-b", 220, 1), ("lab", 130, 6)]
        fixture.private.append(m1.authenticate(fixture.root, db, ip, "TLS1.3", expected_vlan=130))
        _, page = admin.request(PAGE)
        assert history(page)[:3] == [
            ("lab", "6", "130", "Active"), ("lab", "5", "120", "Cleared"), ("lab", "4", "155", "Superseded"),
        ], history(page)
        assert history_row(page, "lab", 6) == []

        # More than 100 registered NAS devices: the unfiltered panel is truncated and a
        # NAS filter reaches any registered NAS, keeps the device, and scopes the history.
        with db:
            db.executemany("INSERT INTO nas_devices(id, enabled) VALUES (?, 1)",
                           [(f"site-{i:03d}",) for i in range(120)])
        _, page = admin.request(PAGE)
        assert "Only the first 100 matching NAS devices are listed." in page
        assert "<code>site-119</code>" not in page
        filtered = f"{PAGE}&nas=site-119"
        _, page = viewer.request(filtered)
        assert "<code>site-119</code>" in page and "<code>lab</code>" not in page
        assert 'name="nas" maxlength="64" value="site-119"' in page
        assert "Show all NAS devices" in page and "No per-NAS override revisions" in page
        _, page = admin.request(f"{PAGE}&nas=branch")
        assert "<code>branch-b</code>" in page and "<code>lab</code>" not in page
        assert history(page) == [("branch-b", "1", "220", "Active")]
        _, page = admin.request(f"{PAGE}&nas=nothing-here")
        assert "No registered NAS devices match this filter." in page

        # A filtered review keeps the filter after commit through the hidden back link.
        key119 = dict(device=m3.DEVICE, nas="site-119")
        _, body = review(admin, **dict(key119, expected_version=0, vlan=310),
                         back=f"/console/policies?device={m3.DEVICE}&nas=site-119")
        confirmation = console.field(body, "confirmation")
        carried = re.search(r'name="back" value="([^"]*)"', body).group(1).replace("&amp;", "&")
        assert "nas=site-119" in carried, carried
        reply, _ = admin.post("/console/policies/apply", confirmation=confirmation, back=carried,
                              expect=303)
        assert "nas=site-119" in reply["Location"], reply["Location"]
        _, page = admin.request(reply["Location"])
        assert "VLAN 310 (revision 1)" in nas_row(page, "site-119")
        assert history(page) == [("site-119", "1", "310", "Active")]

        # More than 100 recorded override revisions: older revisions are reached with
        # history_page, and an older revision listed only there can be restored.
        assert "Older revisions" not in page and "Newer revisions" not in page
        with db:
            db.executemany(
                "INSERT INTO nas_policy_history(nas_id, device_id, policy_version, vlan_id)"
                " VALUES ('branch-b', ?, ?, ?)",
                [(m3.DEVICE, version, 200 + version % 5) for version in range(2, 112)],
            )
            db.execute("UPDATE nas_device_policies SET policy_version=111 WHERE nas_id='branch-b'")
        _, page = admin.request(PAGE)
        assert len(history(page)) == 100 and "Older revisions" in page
        assert "Newer revisions" not in page
        assert history(page)[0] == ("branch-b", "111", str(200 + 111 % 5), "Active"), history(page)[0]
        first_page = history(page)
        _, older = admin.request(f"{PAGE}&history_page=2")
        assert "Newer revisions" in older and "Older revisions" not in older
        older_rows = history(older)
        assert 0 < len(older_rows) < 100, older_rows
        assert not set(older_rows) & set(first_page)
        assert ("lab", "1", "120", "Superseded") in older_rows, older_rows
        assert f'href="/console/policies?device={m3.DEVICE}"' in older
        assert f'href="/console/policies?device={m3.DEVICE}&amp;history_page=2"' in page
        # The NAS filter is kept across history pages, and a filtered older page lists only it.
        _, filtered_old = viewer.request(f"{PAGE}&nas=branch&history_page=2")
        filtered_old_rows = history(filtered_old)
        assert filtered_old_rows and all(row[0] == "branch-b" for row in filtered_old_rows), \
            filtered_old_rows
        assert "history_page=1" not in filtered_old
        assert f"nas=branch" in filtered_old
        # Viewers can page but never see restore actions.
        _, viewer_old = viewer.request(f"{PAGE}&history_page=2")
        assert "Review restore" not in viewer_old and "Newer revisions" in viewer_old
        # Simplified Chinese labels for the history pager.
        viewer.request("/console/preferences?locale=zh-CN&theme=system&next=%2Fconsole%2Fpolicies",
                       expect=303)
        _, zh_old = viewer.request(f"{PAGE}&history_page=2")
        assert "较新的版本" in zh_old and "Newer revisions" not in zh_old
        _, zh_new = viewer.request(PAGE)
        assert "较早的版本" in zh_new and "每页 100 条" in zh_new
        viewer.request("/console/preferences?locale=en&theme=system&next=%2Fconsole%2Fpolicies",
                       expect=303)
        # Restore revision 1 of lab from the older page; the review returns to that page.
        restore_row, = [row for row in history_rows(older)
                        if "<code>lab</code>" in row and 'name="restore_version" value="1"' in row]
        assert 'name="expected_version" value="6"' in restore_row, restore_row
        _, body = review(admin, **dict(device=m3.DEVICE, nas="lab", expected_version=6,
                                       restore_version=1, operation="rollback"),
                         back=f"/console/policies?device={m3.DEVICE}&history_page=2")
        confirmation = console.field(body, "confirmation")
        carried = re.search(r'name="back" value="([^"]*)"', body).group(1).replace("&amp;", "&")
        assert "history_page=2" in carried, carried
        reply, _ = admin.post("/console/policies/apply", confirmation=confirmation, back=carried,
                              expect=303)
        assert "history_page=2" in reply["Location"], reply["Location"]
        assert overrides(db) == [("branch-b", 220, 111), ("lab", 120, 7), ("site-119", 310, 1)]
        assert audit(db, "nas_policy_rolled_back")[-1][1:] == (
            f"lab:{m3.DEVICE}", "version=7,restored_from=1,vlan=120")
        # Pages beyond the end are empty, and explicit page 1 matches the default page.
        _, empty = admin.request(f"{PAGE}&history_page=3")
        assert history(empty) == [] and "Newer revisions" in empty
        _, explicit = admin.request(f"{PAGE}&history_page=1")
        assert "Newer revisions" not in explicit

        # Invalid filters and filters on other pages are rejected.
        for bad in ("0", "-1", "abc", "10002", "4294967296"):
            admin.request(f"{PAGE}&history_page={bad}", expect=400)
        admin.request(f"/console/network?history_page=2", expect=400)
        for bad in ("bad%20nas", "a" * 65):
            admin.request(f"{PAGE}&nas={bad}", expect=400)
        admin.request(f"{PAGE}&nas=lab&unknown=1", expect=400)
        # NAS history is immutable, so the referenced synthetic NAS rows stay registered.
        assert overrides(db) == [("branch-b", 220, 111), ("lab", 120, 7), ("site-119", 310, 1)]

        # NAS-scoped trace search in the console separates branches that reuse
        # the same IPv4 and IPv6 addresses. Synthetic acceptances on "lab" and
        # "branch-b" share 192.0.2.10 and 2001:db8:10::1.
        cert_id = db.execute(
            "SELECT id FROM certificates WHERE device_id=? LIMIT 1", (m3.DEVICE,)
        ).fetchone()[0]
        family = 6 if ip == lab.V6 else 4
        traces = {}
        with db:
            for nas, vlan in (("lab", 120), ("branch-b", 220)):
                trace = db.execute(
                    """INSERT INTO auth_traces(nas_id,family,identifier,decision,eap,framed_count,
                           tls_version,tls_group,mode,transport)
                       VALUES (?,?,78,'accept',1,0,'TLS1.3','X25519','preferred','udp')""",
                    (nas, family),
                ).lastrowid
                grant = f"grant-trace-{nas}"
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
                traces[nas] = trace

        def trace_rows(page):
            body = page.split("Matching grants", 1)[-1]
            return {nas: f">#{trace}</code>" in body for nas, trace in traces.items()}

        def state():
            return (
                overrides(db),
                db.execute("SELECT * FROM nas_policy_history ORDER BY rowid").fetchall(),
                db.execute("SELECT * FROM audit_logs ORDER BY id").fetchall(),
                db.execute("SELECT * FROM grants ORDER BY id").fetchall(),
            )

        before = state()
        _, access = admin.request("/console/diagnostics")
        assert 'name="nas"' in access and "Switch or access point (optional)" in access
        assert '<option value="branch-b"></option>' in access
        for client in (admin, viewer):
            for address in (m2.V4_HOST, m2.FIRST):
                _, both = client.post("/console/diagnostics", expect=200, address=address, limit=20)
                found = trace_rows(both)
                assert found["lab"] and found["branch-b"], (address, found)
                assert "matching grants returned." in both
                _, blank = client.post("/console/diagnostics", expect=200, address=address, nas="", limit=20)
                assert trace_rows(blank) == found
                for nas in ("lab", "branch-b"):
                    _, scoped = client.post("/console/diagnostics", expect=200, address=address, nas=nas, limit=20)
                    assert trace_rows(scoped) == {n: n == nas for n in traces}, (nas, trace_rows(scoped))
                    assert f"matching grants returned for {nas}." in scoped
                    assert f'name="nas" value="{nas}"' in scoped
                _, none = client.post("/console/diagnostics", expect=200, address=address, nas="site-119", limit=20)
                assert trace_rows(none) == {"lab": False, "branch-b": False}
                assert "0 matching grants returned for site-119." in none
            for bad in ("bad nas", "lab/1", "x" * 65, "lab;"):
                _, invalid = client.post("/console/diagnostics", address=m2.V4_HOST, nas=bad, limit=20,
                                         expect=400)
                assert "Enter a valid switch or access point identifier." in invalid
                assert "Matching grants" not in invalid
        # Paging keeps the NAS scope in the hidden fields of the pager form.
        _, first_page = admin.post("/console/diagnostics", expect=200, address=m2.V4_HOST, limit=1)
        assert 'data-page-direction="next"' in first_page
        _, scoped_page = admin.post("/console/diagnostics", expect=200, address=m2.V4_HOST, nas="branch-b", limit=1)
        assert 'data-page-direction="next"' not in scoped_page
        _, second = admin.post("/console/diagnostics", expect=200, address=m2.V4_HOST, limit=1, page=2)
        assert sum(trace_rows(first_page).values()) == 1 and sum(trace_rows(second).values()) == 1
        assert trace_rows(first_page) != trace_rows(second)
        _, scoped_second = admin.post("/console/diagnostics", expect=200, address=m2.V4_HOST,
                                      nas="branch-b", limit=1, page=2)
        assert not any(trace_rows(scoped_second).values())
        assert 'name="nas" value="branch-b"' in scoped_second
        # Chinese labels and summaries.
        admin.request("/console/preferences?locale=zh-CN&theme=system&next=%2Fconsole%2Fpolicies", expect=303)
        _, zh = admin.post("/console/diagnostics", expect=200, address=m2.V4_HOST, nas="lab", limit=20)
        assert "交换机或接入点（可选）" in zh and "在 lab 上找到" in zh
        _, zh_bad = admin.post("/console/diagnostics", address=m2.V4_HOST, nas="bad nas", limit=20, expect=400)
        assert "请输入有效的交换机或接入点标识。" in zh_bad
        admin.request("/console/preferences?locale=en&theme=system&next=%2Fconsole%2Fpolicies", expect=303)
        # The NAS filter never bypasses CSRF or Origin checks.
        admin.request("/console/diagnostics", form=dict(address=m2.V4_HOST, nas="lab", limit=20, csrf="0" * 64),
                      expect=403)
        admin.request("/console/diagnostics", form=dict(address=m2.V4_HOST, nas="lab", limit=20, csrf=admin.csrf),
                      origin="https://other.test", expect=403)
        assert state() == before

        # A disabled viewer loses access to the page and the review route.
        viewer_id, revision, *_ = oc.account(db, oc.VIEWER)
        admin.post("/console/operators/access", operator=viewer_id, revision=revision,
                   role="viewer", enabled="false")
        viewer.request(PAGE, expect=303)
    print("Console per-NAS VLAN override review, roles, CSRF, conflicts and rollback passed", fixture.ips)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    args = parser.parse_args()
    if not __debug__ or m1.PIPE:
        raise SystemExit("Run with assertions and real local sockets")
    for stack in m1.STACKS:
        with tempfile.TemporaryDirectory(prefix="radix-nas-console-") as directory:
            exercise(oc.Fixture(args.binary.resolve(), Path(directory), stack))


if __name__ == "__main__":
    main()
