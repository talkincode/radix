"""Exercise the public repository hooks in disposable, offline Git repositories."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
PUBLIC = "192.0.2.9\n2001:db8::9\n"
PRIVATE = ".".join(("10", "83", "79", "61"))
HOME_PATH = "/" + "/".join(("Users", "synthetic-owner", "lab"))
CANARY = "ghp_" + hashlib.sha256(b"offline hook test").hexdigest()[:36]


class PublicSanitization(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        home = Path(temp.name)
        self.root = home / "repository"
        self.root.mkdir()
        self.env = {"HOME": str(home), "PATH": os.environ["PATH"], "GIT_CONFIG_NOSYSTEM": "1"}
        self.git("init", "-q")
        self.git("config", "user.name", "Synthetic Contributor")
        self.git("config", "user.email", "contributor@example.org")
        self.git("config", "commit.gpgSign", "false")
        for folder in ("scripts", ".githooks"):
            shutil.copytree(ROOT / folder, self.root / folder,
                            ignore=shutil.ignore_patterns("__pycache__"))
        self.note = self.root / "pilot notes.md"

    def invoke(self, *args, blocked=False, path=None):
        env = dict(self.env, PATH=path) if path else self.env
        result = subprocess.run(args, cwd=self.root, env=env, capture_output=True,
                                text=True, timeout=30)
        output = result.stdout + result.stderr
        for marker in (PRIVATE, HOME_PATH, CANARY):
            self.assertNotIn(marker, output, "The hook printed fixture data")
        self.assertNotIn("Traceback", output)
        self.assertEqual(result.returncode != 0, blocked, output)
        return output

    def git(self, *args, **kwargs):
        return self.invoke("git", *args, **kwargs)

    def check(self, mode, **kwargs):
        return self.invoke(sys.executable, "scripts/check_public.py", mode, **kwargs)

    def stage(self, body):
        self.note.write_text(body)
        self.git("add", self.note.name)

    def test_index_message_and_recovery(self):
        self.check("install")
        self.stage(PUBLIC)
        self.git("commit", "-qm", "Record documentation addresses")
        original = self.git("rev-parse", "HEAD")
        self.stage(PRIVATE)
        self.note.write_text(PUBLIC)
        self.git("commit", "-qm", "Record a pilot", blocked=True)
        self.stage(PUBLIC + "Updated\n")
        self.git("commit", "-qm", "Record " + HOME_PATH, blocked=True)
        self.assertEqual(self.git("rev-parse", "HEAD"), original)
        self.note.write_text(PRIVATE)
        self.git("commit", "-qm", "Update the example")
        self.check("tracked")
        self.check("history")

    def test_forced_file_and_missing_scanner(self):
        self.check("install")
        (self.root / ".env").write_text("SAMPLE=1\n")
        self.git("add", "-f", ".env")
        self.git("commit", "-qm", "Check a restricted file", blocked=True)
        self.git("rm", "-qf", ".env")
        self.stage(CANARY)
        self.git("commit", "-qm", "Check a synthetic token", blocked=True)
        self.stage(PUBLIC)
        limited = self.root.parent / "bin"
        limited.mkdir()
        for name in ("git", "sh", "python3"):
            (limited / name).symlink_to(shutil.which(name))
        output = self.git("commit", "-qm", "Check dependencies", blocked=True, path=str(limited))
        self.assertIn("gitleaks", output.lower())
        self.git("commit", "-qm", "Verify recovery")

    def test_deleted_history(self):
        # Simulate a repository that predates the local hooks.
        self.stage(PRIVATE)
        self.git("commit", "-qm", "Record a synthetic pilot")
        self.stage(PUBLIC)
        self.git("commit", "-qm", "Replace the pilot with public examples")
        self.check("install")
        self.check("tracked")
        self.check("history", blocked=True)

        remote = str(self.root.parent / "upstream.git")
        self.git("init", "-q", "--bare", remote)
        self.git("remote", "add", "origin", remote)
        self.git("push", "-q", "origin", "HEAD:main", blocked=True)
        self.assertEqual(self.git("ls-remote", "origin"), "")
        self.git("checkout", "-q", "--orphan", "clean")
        self.git("commit", "-qm", "Publish a clean snapshot")
        self.git("push", "-q", "origin", "HEAD:main")
        self.git("tag", "-a", "pilot", "-m", HOME_PATH)
        self.git("push", "-q", "origin", "pilot", blocked=True)
        self.assertEqual(self.git("ls-remote", "--tags", "origin"), "")

    def test_existing_hooks_and_binary_review(self):
        self.git("config", "core.hooksPath", ".custom")
        self.check("install", blocked=True)
        self.assertEqual(self.git("config", "core.hooksPath"), ".custom\n")
        self.git("config", "--unset", "core.hooksPath")
        self.check("install")
        self.check("install")
        self.note = self.note.with_suffix(".png")
        self.note.write_bytes(b"binary\0fixture")
        self.git("add", self.note.name)
        digest = hashlib.sha256(self.note.read_bytes()).hexdigest()
        manifest = self.root / "scripts/public_assets.sha256"
        manifest.write_text(f"{digest}  {self.note.name}\n")
        self.check("staged", blocked=True)
        self.git("add", "scripts/public_assets.sha256")
        self.check("staged")
        self.note.write_bytes(b"binary\0changed")
        self.git("add", self.note.name)
        self.check("staged", blocked=True)

    def test_field_data_and_paths(self):
        self.check("install")
        samples = [
            ("network-address", "fd42" + ":1::8"),
            ("hardware-address", "-".join(["02", "ab", "be", "ca", "12", "34"])),
            ("email", "owner@" + "example.edu"),
            ("internal-host", "switch." + "internal"),
            ("credential", 'shared_secret=' + '"offline-canary"'),
        ]
        self.stage("\n".join(value for _, value in samples))
        output = self.check("staged", blocked=True)
        for rule, value in samples:
            self.assertIn(rule, output)
            self.assertNotIn(value, output)
        self.stage(PUBLIC)
        self.git("mv", self.note.name, PRIVATE + ".md")
        self.assertIn("path redacted", self.check("staged", blocked=True))


if __name__ == "__main__":
    unittest.main()
