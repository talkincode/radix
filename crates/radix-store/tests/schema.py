"""Run with Python 3 and SQLite >= 3.37. No external services required."""

import sqlite3
import tempfile
import unittest
from pathlib import Path

MIGRATION = (Path(__file__).resolve().parents[1] / "migrations/001_initial.sql").read_text()


class SchemaTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "test.db"
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript(MIGRATION)
        self.assertEqual(self.scalar("PRAGMA journal_mode"), "wal")
        self.assertEqual(self.scalar("PRAGMA foreign_keys"), 1)
        self.assertEqual(self.scalar("PRAGMA synchronous"), 2)
        self.db.executescript("""
            INSERT INTO nas_devices VALUES ('n1', '192.0.2.1', 1), ('n2', '192.0.2.2', 1);
            INSERT INTO users VALUES ('a', 'alice', 'active'), ('b', 'bob', 'active');
            INSERT INTO devices VALUES ('d1', 'a', 'active'), ('d2', 'b', 'active');
            INSERT INTO certificates VALUES
                ('c1', 'ca1', X'01', 'a', 'd1', 1, 100),
                ('c2', 'ca2', X'01', 'b', 'd2', 1, 100);
            INSERT INTO grants VALUES
                ('g1', 'n1', 'c1', 't1', 1, 10, 5),
                ('g2', 'n2', 'c2', 't2', 1, 20, 5);
        """)

    def scalar(self, query):
        return self.db.execute(query).fetchone()[0]

    def reject(self, query):
        with self.assertRaises(sqlite3.IntegrityError):
            self.db.execute(query)

    def test_binding_and_issuer(self):
        insert = "INSERT INTO certificates VALUES "
        self.reject(insert + "('bad', 'ca1', X'02', 'b', 'd1', 1, 100)")
        self.reject(insert + "('dup', 'ca1', X'01', 'b', 'd2', 1, 100)")
        self.reject(insert + "('pad', 'ca1', X'0001', 'a', 'd1', 1, 100)")
        self.reject("UPDATE certificates SET user_id='b', device_id='d2' WHERE id='c1'")
        self.assertEqual(self.scalar("SELECT count(*) FROM certificates"), 2)

    def test_session_scope(self):
        insert = "INSERT INTO online_sessions VALUES "
        self.reject(insert + "('n1', 'AA000001', 'g2', 5)")
        self.db.execute(insert + "('n1', 'AA000001', 'g1', 5), ('n2', 'AA000001', 'g2', 5)")
        self.db.execute("INSERT INTO grants VALUES ('g3', 'n1', 'c1', 't3', 2, 10, 6)")
        self.reject(insert + "('n1', 'AA000001', 'g3', 6)")
        self.assertEqual(self.scalar("SELECT count(*) FROM online_sessions"), 2)

    def test_disabled_or_expired_grants(self):
        insert = "INSERT INTO grants VALUES "
        self.reject(insert + "('g3', 'n1', 'c1', 't3', 1, 10, 101)")
        self.db.execute("UPDATE users SET status='disabled' WHERE id='a'")
        self.reject(insert + "('g3', 'n1', 'c1', 't3', 1, 10, 6)")

    def test_revocation_survives_reopen(self):
        self.db.execute("INSERT INTO certificate_revocations VALUES ('c1', 'admin', 'lost', 7)")
        self.db.commit()
        self.db.close()
        self.db = sqlite3.connect(self.path)
        self.addCleanup(self.db.close)
        self.db.executescript("PRAGMA foreign_keys = ON; PRAGMA synchronous = FULL;")
        self.assertEqual(self.scalar("SELECT cert_id FROM revocation_outbox"), "c1")
        self.assertEqual(self.scalar("SELECT target_id FROM audit_logs"), "c1")
        self.reject("DELETE FROM users WHERE id='a'")
        self.reject("DELETE FROM devices WHERE id='d1'")
        self.reject("DELETE FROM certificates WHERE id='c1'")
        self.db.execute("DELETE FROM revocation_outbox WHERE cert_id='c1'")
        self.reject("DELETE FROM certificate_revocations WHERE cert_id='c1'")
        self.reject("INSERT INTO grants VALUES ('g3', 'n1', 'c1', 't3', 1, 10, 8)")
        self.db.execute("INSERT INTO grants VALUES ('g4', 'n2', 'c2', 't4', 1, 20, 8)")
        self.assertEqual(self.scalar("SELECT cert_id FROM certificate_revocations"), "c1")
        self.assertEqual(self.db.execute("PRAGMA foreign_key_check").fetchall(), [])

    def test_outbox_failure_aborts_whole_statement(self):
        self.db.executescript("""
            CREATE TEMP TRIGGER fail_queue BEFORE INSERT ON revocation_outbox
            BEGIN SELECT RAISE(ABORT, 'injected failure'); END;
        """)
        self.reject("INSERT INTO certificate_revocations VALUES ('c1', 'admin', 'lost', 7)")
        for table in ("certificate_revocations", "audit_logs", "revocation_outbox"):
            self.assertEqual(self.scalar(f"SELECT count(*) FROM {table}"), 0)


if __name__ == "__main__":
    unittest.main()
