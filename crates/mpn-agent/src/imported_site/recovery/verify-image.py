"""Verify a tag-free Docker image save and bind the native image to its recorded ID."""
import hashlib
import json
import pathlib
import platform
import re
import sys
import tarfile

INDEX = {"application/vnd.oci.image.index.v1+json",
         "application/vnd.docker.distribution.manifest.list.v2+json"}
MANIFEST = {"application/vnd.oci.image.manifest.v1+json",
            "application/vnd.docker.distribution.manifest.v2+json"}
ARCH = {"aarch64": "arm64", "arm64": "arm64", "amd64": "amd64", "x86_64": "amd64"}


def require(condition):
    if not condition:
        raise ValueError("invalid Docker archive")


def check(path, recorded):
    require(re.fullmatch(r"sha256:[0-9a-f]{64}", recorded))
    with tarfile.open(path, "r:") as tar:
        entries = {}
        for entry in tar:
            name = pathlib.PurePosixPath(entry.name)
            require(not name.is_absolute() and ".." not in name.parts and (entry.isfile() or entry.isdir()))
            require(str(name) not in entries)
            entries[str(name)] = entry

        def read(name, limit):
            entry = entries[name]
            require(entry.isfile() and entry.size <= limit)
            return tar.extractfile(entry).read()

        def hashed(data):
            return "sha256:" + hashlib.sha256(data).hexdigest()

        def blob(digest):
            require(re.fullmatch(r"sha256:[0-9a-f]{64}", digest))
            return "blobs/sha256/" + digest[7:]

        def untagged(desc):
            for key in ("io.containerd.image.name", "org.opencontainers.image.ref.name"):
                require(desc.get("annotations", {}).get(key) in (None, "", recorded))

        [legacy] = json.loads(read("manifest.json", 2**20))
        require(not legacy.get("RepoTags"))
        if "repositories" in entries:
            require(not json.loads(read("repositories", 2**20)))
        config_data = read(legacy["Config"], 16 * 2**20)
        config_id = hashed(config_data)
        config = json.loads(config_data)
        require(config["os"] == "linux" and config["architecture"] == ARCH[platform.machine().lower()])
        if "index.json" not in entries:
            require(recorded == config_id)
            return

        def reaches_config(desc, depth):
            # A multi-platform index can reference platforms absent from this host's save.
            # Only a present native manifest with the verified chain can prove membership.
            untagged(desc)
            digest = desc["digest"]
            name = blob(digest)
            if name not in entries:
                return False
            raw = read(name, 16 * 2**20)
            require(depth <= 3 and hashed(raw) == digest and len(raw) == desc["size"])
            obj = json.loads(raw)
            if desc["mediaType"] in INDEX:
                return any(reaches_config(child, depth + 1) for child in obj["manifests"])
            if desc["mediaType"] in MANIFEST:
                return (obj["config"]["digest"] == config_id and
                        [blob(layer["digest"]) for layer in obj["layers"]] == legacy["Layers"])
            return False

        [top] = json.loads(read("index.json", 2**20))["manifests"]
        require(recorded in (config_id, top["digest"]) and reaches_config(top, 0))


check(*sys.argv[1:])
