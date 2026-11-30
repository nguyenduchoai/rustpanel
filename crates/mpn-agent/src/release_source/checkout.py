"""Run only as the site account. Both Docker bind sources are root-anchored directories."""
import ctypes
import os
from pathlib import Path
import shutil
import subprocess
import sys
import uuid


def git(root, *args, check=True):
    return subprocess.run(["git", "-C", root, *args], check=check, capture_output=True)


def exists(path):
    return os.path.lexists(path)


def checkout(root):
    return (root / ".git").is_dir() and not (root / ".git").is_symlink()


def untracked(root, use_git=True):
    if not use_git or not checkout(root):
        return [Path(e.name) for e in root.iterdir() if e.name != ".env"]
    result = git(root, "ls-files", "-z", "--others", "--directory", "--").stdout
    return [Path(os.fsdecode(name).rstrip("/")) for name in result.split(b"\0")
            if name and name != b".env"]


def destination(root, rel):
    # Never traverse a symlink in either branch when projecting an untracked path.
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError("Invalid checkout path")
    parent = root
    for part in rel.parts[:-1]:
        parent /= part
        if parent.is_symlink():
            raise ValueError("A release path conflicts with a persistent directory")
        parent.mkdir(exist_ok=True)
    return root / rel


def managed_link(src, bank):
    if src.is_symlink():
        target = Path(os.readlink(src))
        if bank / "original" in target.parents or bank / "shared" in target.parents:
            return target
    return None


def rename(src, dest, flags):
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.renameat2(-100, os.fsencode(src), -100, os.fsencode(dest), flags) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def persist(src, bank):
    existing = managed_link(src, bank)
    if existing:
        return existing
    if src.is_symlink():
        return Path(os.readlink(src))
    # In one exchange the live name becomes a symlink to the very same data inode.
    # Existing file descriptors and uploads to a directory remain valid.
    shared = bank / "shared" / str(uuid.uuid4())
    shared.symlink_to(shared)
    try:
        rename(src, shared, 2)  # RENAME_EXCHANGE
    except OSError:
        shared.unlink()
        raise
    return shared


def project(base, dest, rel, bank):
    src = base / rel
    out = destination(dest, rel)
    if exists(out):
        raise ValueError("A Git path would overwrite an existing application file")
    if base == bank / "original":
        target = src
    else:
        target = persist(src, bank)
    out.symlink_to(target)


def stage(base, dest, url, branch, preserve):
    old_commit = None
    if url:
        if preserve and (base / ".git").is_dir():
            origin = git(base, "config", "--local", "--get-all", "remote.origin.url").stdout
            if os.fsdecode(origin).strip() != url:
                raise ValueError("The VPS Git remote differs from the configured repository")
            git(base, "diff", "--quiet", "--")
            git(base, "diff", "--cached", "--quiet", "--")
            old_commit = git(base, "rev-parse", "--verify", "HEAD").stdout.strip()
        # A standalone object database never changes the outgoing release's HEAD or worktree.
        args = ["git", "clone", "--quiet", "--single-branch", "--branch", branch]
        if old_commit is None:
            args.extend(["--depth", "1"])
        subprocess.run([*args, "--", url, dest], capture_output=True, check=True)
        if old_commit:
            git(dest, "merge-base", "--is-ancestor", old_commit, "HEAD")
    for rel in untracked(base, use_git=bool(url)):
        project(base, dest, rel, dest.parent)


def clear(root):
    for item in root.iterdir():
        if item.is_dir() and not item.is_symlink():
            shutil.rmtree(item)
        else:
            item.unlink()


def retire(base, active):
    bank = base.parent
    keep = False
    for rel in untracked(base):
        src = base / rel
        candidate = active / rel
        target = managed_link(src, bank)
        if target:
            continue
        # A fresh file appeared while the old requests were draining. Hand it forward,
        # or retain the complete retired directory if both releases wrote the same name.
        if exists(candidate):
            if src.is_symlink() and candidate.is_symlink() and os.readlink(src) == os.readlink(candidate):
                continue
            keep = True
            continue
        if active == bank / "original":
            # A legacy container has just regained traffic and still mounts only its original tree.
            rename(src, destination(active, rel), 1)  # RENAME_NOREPLACE
        else:
            project(base, active, rel, bank)
    if checkout(base):
        if git(base, "diff", "--quiet", "--", check=False).returncode or \
                git(base, "diff", "--cached", "--quiet", "--", check=False).returncode:
            keep = True
    if not keep:
        try:
            clear(base)
        except PermissionError:
            # A container may create root-owned build files. The retired directory is retained.
            pass


def retire_original(base, active):
    # Legacy containers have no generation label. Their original tree is also the durable
    # backing for already shared uploads; only link new names and never clear that tree.
    for rel in untracked(base, use_git=checkout(active)):
        try:
            out = destination(active, rel)
        except (FileExistsError, NotADirectoryError, ValueError):
            continue  # A newer release owns this name. The original data stays in place.
        if not exists(out):
            try:
                out.symlink_to(base / rel)
            except FileExistsError:
                pass  # A concurrent new write wins. Both underlying files still exist.


def main():
    if os.geteuid() == 0:
        raise ValueError("Refusing to manage site files as root")
    mode = sys.argv[1]
    base = Path.cwd()
    if mode == "stage":
        stage(base, Path(sys.argv[2]).resolve(strict=True), sys.argv[3], sys.argv[4], sys.argv[5] == "preserve")
    elif mode == "retire":
        retire(base, Path(sys.argv[2]))
    elif mode == "legacy":
        retire_original(base, Path(sys.argv[2]).resolve(strict=True))
    elif mode == "discard":
        clear(base)
    else:
        raise ValueError("Unknown source operation")


try:
    main()
except subprocess.CalledProcessError as error:
    # Git commands can contain private remote URLs. Keep arguments and diagnostics out of receipts.
    sys.exit(f"Git could not prepare this release (exit {error.returncode}).")
except (OSError, ValueError) as error:
    sys.exit(str(error))
