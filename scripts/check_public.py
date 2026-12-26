#!/usr/bin/env python3
"""Check Git objects locally without printing their contents."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from public_rules import RESTRICTED, findings

HOOKS = ("pre-commit", "pre-merge-commit", "pre-applypatch", "commit-msg", "applypatch-msg", "pre-push")
ROOT = Path(__file__).resolve().parents[1]


def git(*args):
    return subprocess.check_output(["git", *args], stderr=subprocess.PIPE)


def install():
    if not all(os.access(ROOT / ".githooks" / hook, os.X_OK) for hook in HOOKS):
        sys.exit("Missing or non-executable Radix hooks.")
    result = subprocess.run(["git", "config", "--get", "core.hooksPath"], capture_output=True)
    if result.returncode == 1:
        directory = Path(os.fsdecode(git("rev-parse", "--git-path", "hooks").strip()))
        if any(p.is_file() and not p.name.endswith(".sample") and os.access(p, os.X_OK)
               for p in directory.glob("*")):
            sys.exit("Existing Git hooks detected. Integrate the Radix hooks without disabling them.")
    elif result.returncode or result.stdout.strip() != b".githooks":
        sys.exit("Check the existing core.hooksPath and integrate the Radix hooks first.")
    git("config", "--local", "core.hooksPath", ".githooks")
    if git("config", "--get", "core.hooksPath").strip() != b".githooks":
        sys.exit("Git did not activate the Radix hooks.")
    print("Radix publication checks enabled for this clone.")


def add_tree(entries, commit=None):
    raw = git("ls-tree", "-rz", commit) if commit else git("ls-files", "--stage", "-z")
    for record in raw.split(b"\0"):
        if not record:
            continue
        info, path = record.split(b"\t", 1)
        mode, second, third = info.split()
        if not commit and third != b"0":
            sys.exit("Resolve index conflicts before checking publication.")
        oid = third if commit else second
        entries.setdefault((mode, oid, path), commit or b"index")


def revisions(mode, remote):
    if git("rev-parse", "--is-shallow-repository").strip() != b"false":
        sys.exit("Fetch full history before checking revisions.")
    if mode == "history":
        tags = git("for-each-ref", "--format=%(objecttype) %(objectname)", "refs/tags")
        return (git("rev-list", "--reverse", "--all").split(),
                [line.split()[1] for line in tags.splitlines() if line.startswith(b"tag ")])
    tips, tags, bases = [], [], []
    for line in sys.stdin.buffer:
        _, tip, _, base = line.split()
        if not tip.strip(b"0"):  # Ref deletion
            continue
        if git("cat-file", "-t", tip).strip() == b"tag":
            tags.append(tip)
        tips.append(git("rev-parse", "--verify", tip + b"^{commit}").strip())
        if base.strip(b"0"):
            bases.append(base)
    if not tips:
        return [], []
    return git("rev-list", "--reverse", *tips, "--not", *bases, "--remotes=" + remote).split(), tags


def objects(mode, argument):
    if mode == "message":
        message = Path(argument).read_bytes()
        # An interactive verbose commit appends a diff that Git strips on save.
        if os.environ.get("GIT_EDITOR") != ":":
            message = message.split(b"\n# ------------------------ >8 ------------------------\n", 1)[0]
        yield "message", "", message
        return
    entries = {}
    commits, tags = [], []
    if mode in ("history", "push"):
        commits, tags = revisions(mode, argument)
        for commit in commits:
            add_tree(entries, commit)
    else:
        add_tree(entries, b"HEAD" if mode == "tracked" else None)
    print(f"Checking {len(entries)} file versions, {len(commits)} commit messages and {len(tags)} tag messages.")
    with subprocess.Popen(["git", "cat-file", "--batch"], stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as reader:
        def read(oid):
            reader.stdin.write(oid + b"\n")
            reader.stdin.flush()
            actual, _, size = reader.stdout.readline().split()
            data = reader.stdout.read(int(size))
            if actual != oid or len(data) != int(size) or reader.stdout.read(1) != b"\n":
                sys.exit("Cannot read a complete Git object.")
            return data

        for oid in commits + tags:
            yield oid[:12].decode(), "", read(oid).split(b"\n\n", 1)[1]
        for (kind, oid, path), commit in entries.items():
            label = commit[:12].decode() + "/" + oid[:10].decode()
            if kind not in (b"100644", b"100755"):
                sys.exit(f"{label}: review non-regular Git entry before publication.")
            yield label, path.decode(), read(oid)
        reader.stdin.close()
        if reader.wait():
            sys.exit("Git object check failed.")


def gitleaks(directory):
    # Opaque filenames prevent path-based exclusions. Ignore local config and inline waivers.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GITLEAKS_")}
    result = subprocess.run(
        ["gitleaks", "dir", "--no-banner", "--redact=100", "--ignore-gitleaks-allow",
         "--report-format=json", "--report-path=-", "--exit-code=42", "."],
        cwd=directory, env=env, capture_output=True)
    if result.returncode not in (0, 42):
        sys.exit("Gitleaks scan failed. Check the local Gitleaks installation.")
    reports = json.loads(result.stdout)
    if not isinstance(reports, list) or bool(reports) != (result.returncode == 42):
        sys.exit("Gitleaks did not return a valid scan result.")
    return reports


def check(mode, argument):
    # Local edits to the asset list cannot approve a staged or committed file.
    source = ":" if mode == "staged" else "HEAD:"
    manifest = subprocess.run(["git", "cat-file", "blob", source + "scripts/public_assets.sha256"],
                              capture_output=True)
    assets = {}
    if not manifest.returncode:
        for line in manifest.stdout.decode().splitlines():
            digest, name = line.split("  ", 1)
            assets[name] = digest
    locations, issues, hidden = [], set(), set()
    with tempfile.TemporaryDirectory(prefix="radix-check-") as temp:
        def inspect(label, path, data, filename=False):
            index = len(locations)
            locations.append((label, path, filename))
            if filename and RESTRICTED.search(path):
                issues.add((index, 0, "restricted-file"))
            try:
                text = data.decode()
            except UnicodeDecodeError:
                text = None
            image = path.lower().endswith((".png", ".icns", ".ico", ".jpg", ".jpeg", ".webp", ".gif"))
            if text is None or "\0" in text:
                if image and assets.get(path) == hashlib.sha256(data).hexdigest():
                    return
                issues.add((index, 0, "unreviewed-binary"))
                return
            if not filename and image:
                issues.add((index, 0, "invalid-image"))
            for line, rule in findings(text, "" if filename else path):
                issues.add((index, line, rule))
            (Path(temp) / str(index)).write_bytes(data)

        seen_paths = set()
        for label, path, data in objects(mode, argument):
            if path and path not in seen_paths:
                inspect(label, path, path.encode(), filename=True)
                seen_paths.add(path)
            inspect(label, path, data)
        if locations:
            for report in gitleaks(temp):
                index = int(Path(report["File"]).name)
                issues.add((index, int(report["StartLine"]), "gitleaks/" + report["RuleID"]))
    for index, _, _ in issues:
        _, path, filename = locations[index]
        if filename:
            hidden.add(path)
    for index, line, rule in sorted(issues):
        label, path, _ = locations[index]
        name = "[path redacted]" if path in hidden else (ascii(path) if path else "message")
        print(f"{label} {name}:{line} {rule}", file=sys.stderr)
    if issues:
        sys.exit(f"Publication blocked. Review {len(issues)} findings privately, sanitize and retry.")
    print("Public content checks passed.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["install", "staged", "tracked", "message", "history", "push"])
    parser.add_argument("argument", nargs="?")
    args = parser.parse_args()
    if (args.mode in ("push", "message")) != bool(args.argument):
        parser.error("Only message and push require an additional argument.")
    if not shutil.which("gitleaks"):
        sys.exit("Gitleaks is required for public content checks.")
    if git("rev-parse", "--show-prefix").strip():
        sys.exit("Run this check at the repository root.")
    if args.mode == "install":
        install()
    else:
        check(args.mode, args.argument)


if __name__ == "__main__":
    try:
        main()
    except (OSError, subprocess.SubprocessError, ValueError, IndexError, KeyError, TypeError):
        sys.exit("Publication check failed. Verify Git, UTF-8 input and Gitleaks locally.")
