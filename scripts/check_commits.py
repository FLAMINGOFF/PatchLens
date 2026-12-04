"""Check Git commit identities and messages for a revision range."""

import argparse
import subprocess
import sys
from collections.abc import Sequence

IDENTITY = ("FLAMINGOFF", "117170753+FLAMINGOFF@users.noreply.github.com")
FORBIDDEN_MARKERS = ("Co-authored-by", "Signed-off-by", "Generated with")


def violations(revision_range: str) -> list[str]:
    result = subprocess.run(
        [
            "git",
            "log",
            "--no-show-signature",
            "--no-notes",
            "--encoding=UTF-8",
            "-z",
            "--format=tformat:%H%x00%an%x00%ae%x00%cn%x00%ce%x00%B",
            "--end-of-options",
            revision_range,
            "--",
        ],
        check=True,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
    )
    fields = result.stdout.split("\0")[:-1]
    if len(fields) % 6:
        raise ValueError("Unexpected git log output")

    findings = []
    for index in range(0, len(fields), 6):
        sha, author, author_email, committer, committer_email, message = fields[
            index : index + 6
        ]
        for role, (name, email) in (
            ("author", (author, author_email)),
            ("committer", (committer, committer_email)),
        ):
            if (name, email) != IDENTITY:
                expected_name, expected_email = IDENTITY
                findings.append(
                    f"{sha}: {role} is {name} <{email}>; expected {expected_name} <{expected_email}>"
                )

        message_lower = message.casefold()
        for marker in FORBIDDEN_MARKERS:
            if marker.casefold() in message_lower:
                findings.append(f"{sha}: commit message contains {marker}")

    return findings


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("revision_range", nargs="?", default="origin/main..HEAD")
    args = parser.parse_args(argv)
    try:
        findings = violations(args.revision_range)
    except subprocess.CalledProcessError as error:
        print(f"Unable to read commits: {error.stderr.strip()}", file=sys.stderr)
        return 2
    except (OSError, ValueError) as error:
        print(f"Unable to read commits: {error}", file=sys.stderr)
        return 2

    for finding in findings:
        print(finding, file=sys.stderr)
    if findings:
        return 1

    print(f"Commit policy passed for {args.revision_range}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
