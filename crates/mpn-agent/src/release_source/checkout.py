"""Run only as the site account. Both Docker bind sources are root-anchored directories."""
import ctypes
import hashlib
import json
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


def clean_revision(base, url):
    origin = git(base, "config", "--local", "--get-all", "remote.origin.url").stdout
    if os.fsdecode(origin).strip() != url:
        raise ValueError("The VPS Git remote differs from the configured repository")
    if git(base, "diff", "--quiet", "--", check=False).returncode or git(base, "diff", "--cached", "--quiet", "--", check=False).returncode:
        raise ValueError("The active Git checkout contains local edits. Commit or preserve them before deploying.")
    return git(base, "rev-parse", "--verify", "HEAD").stdout.strip().decode("ascii")


def stage(base, dest, url, branch, mode):
    old_commit = None
    if url:
        if checkout(base):
            old_commit = clean_revision(base, url)
        # A standalone object database never changes the outgoing release's HEAD or worktree.
        args = ["git", "clone", "--quiet", "--single-branch", "--branch", branch]
        if old_commit is None:
            args.extend(["--depth", "1"])
        git_env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
        deploy_key = Path.home() / ".ssh" / "rustpanel_deploy_ed25519"
        if deploy_key.is_file():
            git_env["GIT_SSH_COMMAND"] = (
                f"ssh -i {deploy_key} -o IdentitiesOnly=yes "
                "-o StrictHostKeyChecking=accept-new -o BatchMode=yes"
            )
        subprocess.run([*args, "--", url, dest], capture_output=True, check=True, env=git_env)
        if old_commit:
            git(dest, "merge-base", "--is-ancestor", old_commit, "HEAD")
        (dest / ".git/rustpanel-base").write_text(old_commit or "")
    if mode == "native":
        return
    for rel in untracked(base, use_git=bool(url)):
        project(base, dest, rel, dest.parent)


def verify_base(base, dest, url):
    expected = (dest / ".git/rustpanel-base").read_text()
    if (clean_revision(base, url) if checkout(base) else "") != expected:
        raise ValueError("The active commit changed while the candidate was building.")


def fingerprint(path):
    if path.is_symlink():
        return "link:" + os.readlink(path)
    if not path.is_file():
        raise ValueError("Unexpected special file in candidate build output")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def built_files(root):
    result = git(root, "ls-files", "-z", "--others", "--").stdout
    return {os.fsdecode(name): fingerprint(root / os.fsdecode(name)) for name in result.split(b"\0")
            if name and name != b".env"}


def attach_native(base, dest, refresh=False):
    # Only build products were allowed into the isolated tree before this point. Record them
    # separately so the next checkout may replace them but cannot clobber uploads/hotfixes.
    manifest = Path(".git/rustpanel-built-files")
    generated = json.loads((dest / manifest).read_text()) if refresh else built_files(dest)
    old = json.loads((base / manifest).read_text()) if checkout(base) and (base / manifest).is_file() else {}
    if not refresh:
        (dest / manifest).write_text(json.dumps(generated))
    def attach(rel):
        src, out = base / rel, dest / rel
        key = os.fspath(rel)
        if out.is_symlink() and src.exists() and out.exists() and os.path.samefile(src, out):
            return
        if src.is_dir() and not src.is_symlink():
            # Share whole writable directories when no build products exist below them.
            if not exists(out) and not any(p.startswith(key + "/") for p in old):
                project(base, dest, rel, dest.parent)
                return
            if exists(out) and (out.is_symlink() or not out.is_dir()):
                raise ValueError("A new release conflicts with an existing application directory")
            for child in src.iterdir():
                attach(rel / child.name)
            return
        if key in old and old[key] == fingerprint(src):
            return
        if exists(out):
            if key in generated and fingerprint(src) == generated[key]:
                return
            raise ValueError("A new Git or generated file conflicts with existing site data: " + key)
        project(base, dest, rel, dest.parent)
    for rel in untracked(base):
        attach(rel)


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
        stage(base, Path(sys.argv[2]).resolve(strict=True), sys.argv[3], sys.argv[4], sys.argv[5])
    elif mode in ("native-attach", "native-refresh"):
        attach_native(base, Path(sys.argv[2]).resolve(strict=True), refresh=mode == "native-refresh")
    elif mode == "verify-base":
        verify_base(base, Path(sys.argv[2]), sys.argv[3])
    elif mode == "retire-native":
        # These are outputs recorded before runtime data was attached. Only remove unmodified
        # outputs. A local override or sibling data file goes through the regular retirement rules.
        manifest = base / ".git/rustpanel-built-files"
        if manifest.is_file():
            for name, expected in json.loads(manifest.read_text()).items():
                rel = Path(name)
                if rel.is_absolute() or ".." in rel.parts or ".git" in rel.parts:
                    raise ValueError("Invalid generated release path")
                file = base / rel
                if not any((base / p).is_symlink() for p in rel.parents) and exists(file) and fingerprint(file) == expected:
                    file.unlink()
                    parent = file.parent
                    while parent != base:
                        try:
                            parent.rmdir()
                        except OSError:
                            break
                        parent = parent.parent
        retire(base, Path(sys.argv[2]).resolve(strict=True))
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
