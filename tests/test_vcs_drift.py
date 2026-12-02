"""Integration tests exercising real Mercurial (hg) and Git repositories."""

from __future__ import annotations

import pathlib
import subprocess

from vcs_drift.auditor import compare_mirrors, inspect_hg_repo
from vcs_drift.cli import main as cli_main


def _run(cmd: list[str], cwd: pathlib.Path) -> None:
    subprocess.run(cmd, cwd=str(cwd), check=True, capture_output=True, text=True)


def _init_hg(path: pathlib.Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    _run(["hg", "init"], path)
    (path / ".hg/hgrc").write_text(
        "[ui]\nusername = Dev <dev@corp.local>\n", encoding="utf-8"
    )


def _init_git(path: pathlib.Path) -> None:
    path.mkdir(parents=True, exist_ok=True)
    _run(["git", "init", "-b", "main"], path)
    _run(["git", "config", "user.name", "Dev"], path)
    _run(["git", "config", "user.email", "dev@corp.local"], path)


def test_hg_git_mirror_parity_and_drift_detection(tmp_path: pathlib.Path) -> None:
    hg_dir = tmp_path / "repo-hg"
    git_dir = tmp_path / "repo-git"
    _init_hg(hg_dir)
    _init_git(git_dir)

    # Identical 1-commit + bookmark/branch + tag state
    (hg_dir / "app.py").write_text("print('ok')\n", encoding="utf-8")
    _run(["hg", "add", "app.py"], hg_dir)
    _run(["hg", "commit", "-m", "initial"], hg_dir)
    _run(["hg", "bookmark", "main"], hg_dir)
    _run(["hg", "tag", "v0.1.0"], hg_dir)

    (git_dir / "app.py").write_text("print('ok')\n", encoding="utf-8")
    _run(["git", "add", "app.py"], git_dir)
    _run(["git", "commit", "-m", "initial"], git_dir)
    _run(["git", "tag", "v0.1.0"], git_dir)

    # `hg tag` creates a metadata commit in Mercurial (.hgtags), so commit_count is 2 vs 1
    # Check bookmark & tag parity cleanly
    report = compare_mirrors(hg_dir, git_dir)
    assert report.missing_in_git_refs == ()
    assert report.missing_in_hg_refs == ()
    assert report.missing_in_git_tags == ()

    # Introduce bookmark + tag drift in hg
    _run(["hg", "bookmark", "feature/payments"], hg_dir)
    _run(["hg", "tag", "v0.2.0"], hg_dir)
    drifted = compare_mirrors(hg_dir, git_dir)
    assert drifted.in_sync is False
    assert "feature/payments" in drifted.missing_in_git_refs
    assert "v0.2.0" in drifted.missing_in_git_tags


def test_hg_revset_secret_and_oversized_blob_detection(tmp_path: pathlib.Path) -> None:
    hg_dir = tmp_path / "sec-hg"
    _init_hg(hg_dir)

    # Commit 1: clean
    (hg_dir / "readme.txt").write_text("clean\n", encoding="utf-8")
    _run(["hg", "add", "readme.txt"], hg_dir)
    _run(["hg", "commit", "-m", "clean"], hg_dir)

    # Commit 2: accidentally committed AWS key & large artifact
    fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
    (hg_dir / "config.env").write_text(f"AWS_KEY={fake_aws}\n", encoding="utf-8")
    (hg_dir / "dump.bin").write_bytes(b"\x00" * 4096)
    _run(["hg", "add", "config.env", "dump.bin"], hg_dir)
    _run(["hg", "commit", "-m", "oops"], hg_dir)

    snap = inspect_hg_repo(hg_dir, max_blob_bytes=1024)
    assert snap.commit_count == 2
    assert any(s.rule == "AWS_ACCESS_KEY" for s in snap.secrets)
    assert any(
        b.path == "dump.bin" and b.size_bytes == 4096 for b in snap.oversized_blobs
    )

    # CLI returns non-zero exit code when violations exist
    assert cli_main(["scan-hg", str(hg_dir), "--max-blob-bytes", "1024"]) == 1
