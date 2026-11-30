"""Copy only concrete files/directories from a bounded tar into an empty private directory."""
import hashlib
import os
import sys
import tarfile


def extract(stream, expected_files, expected_bytes):
    seen = set()
    files = total = 0
    with tarfile.open(mode="r|", fileobj=stream, encoding="utf-8", errors="strict") as archive:
        for item in archive:
            if len(seen) >= 100_000:
                raise ValueError("entry limit")
            name = item.name
            if name in (".", "./") and item.isdir():
                if "." in seen:
                    raise ValueError("duplicate root")
                seen.add(".")
                continue
            name = name.removeprefix("./").removesuffix("/")
            parts = name.split("/")
            if (len(name.encode("utf-8")) > 4096 or len(parts) > 64 or
                    any(p in ("", ".", "..") or len(p.encode("utf-8")) > 255 for p in parts) or
                    any(ord(c) < 32 or ord(c) == 127 or c == "\\" for c in name) or name in seen):
                raise ValueError("unsafe or repeated path")
            seen.add(name)
            if item.isdir() and item.size == 0:
                os.makedirs(name, mode=0o755, exist_ok=True)
                continue
            if item.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or item.sparse is not None:
                raise ValueError("unsupported archive entry")
            if item.size < 0 or total + item.size > expected_bytes or files >= expected_files:
                raise ValueError("payload exceeds declared size")
            if len(parts) > 1:
                os.makedirs("/".join(parts[:-1]), mode=0o755, exist_ok=True)
            digest = hashlib.sha256()
            size = 0
            with archive.extractfile(item) as source, open(name, "xb") as output:
                while chunk := source.read(131072):
                    digest.update(chunk)
                    output.write(chunk)
                    size += len(chunk)
                output.flush()
                os.fsync(output.fileno())
            # Re-read the materialized bytes before handing them to a web process.
            verified = hashlib.sha256()
            with open(name, "rb") as target:
                while chunk := target.read(131072):
                    verified.update(chunk)
            if size != item.size or digest.digest() != verified.digest():
                raise ValueError("file verification failed")
            os.chmod(name, 0o600 if name == "wp-config.php" else 0o644)
            files += 1
            total += size
    if files != expected_files or total != expected_bytes:
        raise ValueError("file inventory differs from archive")
    for directory, _, _ in os.walk(".", topdown=False):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


if __name__ == "__main__":
    try:
        os.umask(0o022)
        extract(sys.stdin.buffer, int(sys.argv[1]), int(sys.argv[2]))
    except Exception:
        sys.exit(1)
