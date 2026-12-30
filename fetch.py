#!/usr/bin/env python3
"""fetch.py: get every recording and the table of network owners.

Each file comes from a public GitHub address at a fixed commit, and its
SHA-256 must match the one in sources.json.

Usage:  python3 fetch.py

The recordings are traffic of malware. This script only saves them as files.
Nothing in them is ever run or opened as anything but text.
"""
import hashlib
import json
import os
import shutil
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, "data")


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def place(entry):
    """Where a file of sources.json is kept on disk."""
    if "recording" not in entry:
        return os.path.join(DATA, entry["name"])
    name = entry["log"] + ".log" + (".gz" if entry["gz"] else "")
    return os.path.join(DATA, entry["recording"], name)


def address(entry):
    if "url" in entry:
        return entry["url"]
    return "https://raw.githubusercontent.com/{repo}/{commit}/{path}".format(**entry)


def open_file(entry):
    """The download. Files in Git LFS have an address that is only good for a while, so ask for one first."""
    if not entry.get("lfs"):
        return urllib.request.urlopen(address(entry), timeout=120)
    question = json.dumps({"operation": "download", "transfers": ["basic"],
                           "objects": [{"oid": entry["sha256"], "size": entry["size"]}]}).encode()
    kind = "application/vnd.git-lfs+json"
    request = urllib.request.Request(f"https://github.com/{entry['repo']}.git/info/lfs/objects/batch", question,
                                     {"Accept": kind, "Content-Type": kind})
    with urllib.request.urlopen(request, timeout=120) as answer:
        action = json.load(answer)["objects"][0]["actions"]["download"]
    return urllib.request.urlopen(urllib.request.Request(action["href"], headers=action.get("header", {})), timeout=120)


def get(entry):
    """Make sure the file is there with the right checksum. Returns how it got there."""
    target, want = place(entry), entry["sha256"]
    if os.path.exists(target) and sha256_of(target) == want:
        return "already there"
    os.makedirs(os.path.dirname(target), exist_ok=True)
    part = target + ".part"
    with open_file(entry) as answer, open(part, "wb") as f:
        shutil.copyfileobj(answer, f)
    got = sha256_of(part)
    if got != want:
        os.remove(part)
        raise SystemExit(f"fetch.py: wrong checksum for {address(entry)}\n  wanted {want}\n  got    {got}")
    os.replace(part, target)
    return "downloaded"


def main():
    with open(os.path.join(HERE, "sources.json"), encoding="utf-8") as f:
        sources = json.load(f)
    for entry in sources["files"] + [sources["owners"]]:
        how = get(entry)
        print(f"{how:13} {os.path.relpath(place(entry), HERE)}")


if __name__ == "__main__":
    main()
