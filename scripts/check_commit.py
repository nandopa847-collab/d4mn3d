#!/usr/bin/env python3
"""Check commit messages against the project convention.

Usage: python scripts/check_commit.py [rev-range]

Without a range it checks HEAD. A push range with a zero before SHA checks
only the pushed commit.
"""

from __future__ import annotations

import re
import subprocess
import sys

TYPES = "feat|fix|docs|test|build|ci|perf|refactor|chore|revert"
SUBJECT = re.compile(rf"^({TYPES})(\([a-z0-9_.-]+\))?: [a-z0-9][^\n]*$")
MAX_SUBJECT = 72
MAX_BODY_LINES = 6
MAX_LINE = 100


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def rev_list(spec: str) -> list[str]:
    if ".." in spec:
        left, right = spec.split("..", 1)
        if not right:
            right = "HEAD"
        if (
            not left
            or re.fullmatch(r"0+", left)
            or subprocess.run(
                ["git", "rev-parse", "--verify", "--quiet", f"{left}^{{commit}}"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            ).returncode
            != 0
        ):
            spec = f"{right}^{{commit}}"
            return [git("rev-parse", spec)] if right else []
        return git("rev-list", f"{left}..{right}").splitlines()
    if not spec or re.fullmatch(r"0+", spec):
        return []
    return [git("rev-parse", f"{spec}^{{commit}}")]


def check(sha: str) -> list[str]:
    message = git("show", "-s", "--format=%B", sha)
    lines = message.splitlines()
    subject = lines[0] if lines else ""
    errors: list[str] = []
    if len(subject) > MAX_SUBJECT:
        errors.append(f"subject is {len(subject)} chars (max {MAX_SUBJECT})")
    if subject.endswith("."):
        errors.append("subject ends with a period")
    if not SUBJECT.match(subject):
        errors.append("subject must match 'type(scope): lowercase summary'")
    body = [line.rstrip() for line in lines[1:]]
    while body and not body[0]:
        body.pop(0)
    while body and not body[-1]:
        body.pop()
    if len(body) > MAX_BODY_LINES:
        errors.append(f"body has {len(body)} lines (max {MAX_BODY_LINES})")
    for line in body:
        if len(line) > MAX_LINE:
            errors.append(f"body line exceeds {MAX_LINE} chars")
            break
    return errors


def main() -> int:
    spec = sys.argv[1] if len(sys.argv) > 1 else "HEAD"
    commits = rev_list(spec)
    failed = 0
    for sha in commits:
        subject = git("show", "-s", "--format=%s", sha)
        if subject.startswith("Merge "):
            continue
        errors = check(sha)
        if errors:
            failed += 1
            print(f"{sha[:7]} {subject}")
            for error in errors:
                print(f"  - {error}")
    if failed:
        print(f"{failed} commit(s) do not follow the convention")
        return 1
    print(f"ok: {len(commits)} commit(s) checked")
    return 0


if __name__ == "__main__":
    sys.exit(main())
