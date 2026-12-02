"""Mercurial (hg) & Git mirror drift, revset secret scanning, and binary bloat auditor."""

from __future__ import annotations

import pathlib
import re
import subprocess
from dataclasses import dataclass

SECRET_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("GITHUB_TOKEN", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("OPENAI_KEY", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    (
        "PRIVATE_KEY_PEM",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    ),
)


@dataclass(frozen=True)
class SecretFinding:
    vcs: str
    revision: str
    rule: str


@dataclass(frozen=True)
class BlobFinding:
    path: str
    size_bytes: int


@dataclass(frozen=True)
class HgSnapshot:
    bookmarks: dict[str, str]
    tags: set[str]
    commit_count: int
    head_count: int
    secrets: tuple[SecretFinding, ...]
    oversized_blobs: tuple[BlobFinding, ...]


@dataclass(frozen=True)
class GitSnapshot:
    branches: set[str]
    tags: set[str]
    commit_count: int


@dataclass(frozen=True)
class MirrorDriftReport:
    in_sync: bool
    missing_in_git_refs: tuple[str, ...]
    missing_in_hg_refs: tuple[str, ...]
    missing_in_git_tags: tuple[str, ...]
    commit_count_delta: int
    hg_secrets: tuple[SecretFinding, ...]
    hg_oversized_blobs: tuple[BlobFinding, ...]


def _run(cmd: list[str], cwd: pathlib.Path) -> str:
    proc = subprocess.run(cmd, cwd=str(cwd), capture_output=True, text=True, check=True)
    return proc.stdout


def inspect_hg_repo(
    repo_path: pathlib.Path, *, max_blob_bytes: int = 1_048_576
) -> HgSnapshot:
    """Inspects a Mercurial repository using revsets, bookmarks, tags, and patch scans."""
    raw_log = _run(
        ["hg", "log", "-r", "all()", "--template", "{rev}:{node|short}\n"], repo_path
    )
    revs = [line.strip() for line in raw_log.splitlines() if line.strip()]

    raw_heads = _run(["hg", "heads", "--template", "{node|short}\n"], repo_path)
    heads = [line.strip() for line in raw_heads.splitlines() if line.strip()]

    bookmarks: dict[str, str] = {}
    raw_bm = _run(
        ["hg", "bookmarks", "--template", "{bookmark}:{node|short}\n"], repo_path
    )
    for line in raw_bm.splitlines():
        if ":" in line:
            name, node = line.strip().split(":", 1)
            bookmarks[name.strip()] = node.strip()

    tags: set[str] = set()
    raw_tags = _run(["hg", "tags", "--template", "{tag}\n"], repo_path)
    for line in raw_tags.splitlines():
        t = line.strip()
        if t and t != "tip":
            tags.add(t)

    # Scan diffs across all Mercurial revisions for leaked credentials
    secrets: list[SecretFinding] = []
    for entry in revs:
        rev_num = entry.split(":", 1)[0]
        patch = _run(["hg", "export", "-r", rev_num], repo_path)
        for rule_name, pattern in SECRET_PATTERNS:
            if pattern.search(patch):
                secrets.append(SecretFinding(vcs="hg", revision=entry, rule=rule_name))

    # Check tracked files in working tip against max_blob_bytes
    oversized: list[BlobFinding] = []
    manifest_out = _run(["hg", "files"], repo_path)
    for rel in manifest_out.splitlines():
        rel_clean = rel.strip()
        if not rel_clean:
            continue
        fp = repo_path / rel_clean
        if fp.is_file():
            sz = fp.stat().st_size
            if sz > max_blob_bytes:
                oversized.append(BlobFinding(path=rel_clean, size_bytes=sz))

    return HgSnapshot(
        bookmarks=bookmarks,
        tags=tags,
        commit_count=len(revs),
        head_count=len(heads),
        secrets=tuple(secrets),
        oversized_blobs=tuple(oversized),
    )


def inspect_git_repo(repo_path: pathlib.Path) -> GitSnapshot:
    """Inspects local Git branches, tags, and total reachable commits."""
    branches_raw = _run(
        ["git", "for-each-ref", "--format=%(refname:short)", "refs/heads"], repo_path
    )
    branches = {b.strip() for b in branches_raw.splitlines() if b.strip()}

    tags_raw = _run(["git", "tag"], repo_path)
    tags = {t.strip() for t in tags_raw.splitlines() if t.strip()}

    count_raw = _run(["git", "rev-list", "--all", "--count"], repo_path).strip()
    commit_count = int(count_raw) if count_raw else 0

    return GitSnapshot(branches=branches, tags=tags, commit_count=commit_count)


def compare_mirrors(
    hg_path: pathlib.Path,
    git_path: pathlib.Path,
    *,
    max_blob_bytes: int = 1_048_576,
) -> MirrorDriftReport:
    """Compares a Mercurial source repository against its Git mirror."""
    hg = inspect_hg_repo(hg_path, max_blob_bytes=max_blob_bytes)
    git = inspect_git_repo(git_path)

    hg_refs = set(hg.bookmarks.keys())
    missing_in_git_refs = tuple(sorted(hg_refs - git.branches))
    missing_in_hg_refs = tuple(sorted(git.branches - hg_refs))
    missing_in_git_tags = tuple(sorted(hg.tags - git.tags))
    delta = abs(hg.commit_count - git.commit_count)

    in_sync = (
        not missing_in_git_refs
        and not missing_in_hg_refs
        and not missing_in_git_tags
        and delta == 0
        and not hg.secrets
        and not hg.oversized_blobs
    )

    return MirrorDriftReport(
        in_sync=in_sync,
        missing_in_git_refs=missing_in_git_refs,
        missing_in_hg_refs=missing_in_hg_refs,
        missing_in_git_tags=missing_in_git_tags,
        commit_count_delta=delta,
        hg_secrets=hg.secrets,
        hg_oversized_blobs=hg.oversized_blobs,
    )
