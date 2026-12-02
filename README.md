# VCS Drift (`vcs-drift`)

**Mercurial (`hg`) & Git Dual-VCS Mirror Drift Auditor, Revset Secret Scanner, and Migration Guard.**

Built for engineering teams operating dual `hg`/`git` workflows (`hg-git`) or migrating legacy Mercurial monorepos to Git.

---

## Capabilities

- **Mercurial Revset History & Secret Audit (`scan-hg`):** walks `hg log -r "all()"` and `hg export`, detecting leaked credentials (`AKIA...`, `ghp_...`, `sk-...`, PEM private keys) in historical commits plus oversized binary blobs.
- **Dual-VCS Mirror Parity (`diff-mirrors`):** compares `hg bookmarks` vs `git` branches, `hg tags` vs `git tag`, and commit counts, failing CI (`exit 1`) on ref drift or policy violations.

## Run Tests

```bash
PYTHONPATH=src pytest -v
```
