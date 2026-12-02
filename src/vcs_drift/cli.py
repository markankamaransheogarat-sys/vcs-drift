"""CLI entry point for vcs-drift."""

from __future__ import annotations

import argparse
import dataclasses
import json
import pathlib

from .auditor import compare_mirrors, inspect_hg_repo


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vcs-drift", description="Mercurial & Git Dual-VCS Auditor"
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    scan = sub.add_parser(
        "scan-hg", help="Scan a Mercurial repo for secrets, oversized blobs, and heads"
    )
    scan.add_argument("hg_repo", type=pathlib.Path)
    scan.add_argument("--max-blob-bytes", type=int, default=1_048_576)

    diff = sub.add_parser(
        "diff-mirrors",
        help="Compare Mercurial bookmarks/tags/commits against a Git mirror",
    )
    diff.add_argument("hg_repo", type=pathlib.Path)
    diff.add_argument("git_repo", type=pathlib.Path)
    diff.add_argument("--max-blob-bytes", type=int, default=1_048_576)

    args = parser.parse_args(argv)

    if args.cmd == "scan-hg":
        snap = inspect_hg_repo(args.hg_repo, max_blob_bytes=args.max_blob_bytes)
        payload = {
            "bookmarks": snap.bookmarks,
            "tags": sorted(snap.tags),
            "commit_count": snap.commit_count,
            "head_count": snap.head_count,
            "secrets": [dataclasses.asdict(s) for s in snap.secrets],
            "oversized_blobs": [dataclasses.asdict(b) for b in snap.oversized_blobs],
        }
        print(json.dumps(payload, indent=2))
        return 1 if (snap.secrets or snap.oversized_blobs) else 0

    report = compare_mirrors(
        args.hg_repo, args.git_repo, max_blob_bytes=args.max_blob_bytes
    )
    payload = dataclasses.asdict(report)
    print(json.dumps(payload, indent=2))
    return 0 if report.in_sync else 1


if __name__ == "__main__":
    raise SystemExit(main())
