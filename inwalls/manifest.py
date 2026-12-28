"""Record portable relative paths, byte sizes and SHA-256 digests."""
import argparse
import hashlib
import json
from pathlib import Path


def inventory(root):
    if root.is_symlink() or not root.is_dir():
        raise ValueError("Supply a real directory")
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        before = path.stat()
        with path.open("rb") as stream:
            digest = hashlib.file_digest(stream, "sha256").hexdigest()
        after = path.stat()
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (
            after.st_size, after.st_mtime_ns, after.st_ino
        ):
            raise RuntimeError(f"File changed while reading: {path}")
        yield dict(path=path.relative_to(root).as_posix(), size=after.st_size,
                   modified_ns=after.st_mtime_ns, sha256=digest)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    print(json.dumps(list(inventory(parser.parse_args().root)), indent=2))
