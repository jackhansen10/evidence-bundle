"""Walking a bundle directory and hashing what's in it."""

from __future__ import annotations

import hashlib
import os
import unicodedata
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from pathlib import Path
from typing import IO

from .manifest import MANIFEST_NAME, path_problem

_CHUNK = 1 << 20


@dataclass
class Tree:
    """The files under a bundle directory, keyed by their path in the bundle."""

    files: dict[str, Path] = field(default_factory=dict)
    # Entries a bundle can't hold, such as symbolic links, and why.
    unsupported: dict[str, str] = field(default_factory=dict)


def scan(root: Path, exclude: Sequence[str] = ()) -> Tree:
    """List the files under `root`, apart from the manifest and anything excluded.

    Symbolic links are reported rather than followed: a link can point outside the
    bundle, and what it points to can change without the bundle changing.
    """
    tree = Tree()

    def visit(directory: Path, prefix: str) -> None:
        with os.scandir(directory) as entries:
            for entry in sorted(entries, key=lambda found: found.name):
                path = prefix + entry.name
                if path == MANIFEST_NAME or is_excluded(path, exclude):
                    continue
                problem = path_problem(path)
                if problem:
                    tree.unsupported[path] = problem
                elif entry.is_symlink():
                    tree.unsupported[path] = "it is a symbolic link"
                elif entry.is_dir():
                    visit(Path(entry.path), path + "/")
                elif entry.is_file():
                    tree.files[path] = Path(entry.path)
                else:
                    tree.unsupported[path] = "it is not a regular file or directory"

    visit(root, "")
    return tree


def is_excluded(path: str, patterns: Sequence[str]) -> bool:
    """Whether a bundle path, or a directory it's in, matches an --exclude pattern.

    A pattern with a slash is matched against the path, and one without is matched
    against the name, so ".DS_Store" matches at any depth.
    """
    parts = path.split("/")
    for depth in range(1, len(parts) + 1):
        ancestor, name = "/".join(parts[:depth]), parts[depth - 1]
        if any(fnmatchcase(ancestor if "/" in pattern else name, pattern) for pattern in patterns):
            return True
    return False


def name_clashes(paths: Iterable[str]) -> list[list[str]]:
    """Groups of paths that differ only in case or Unicode normalization.

    macOS treats such names as the same file by default, and Windows does for case, so
    copying a bundle that holds both onto either leaves a single file behind. When two directories
    clash, only the directories are reported, not every path under them.
    """
    groups: dict[str, set[str]] = {}
    for path in paths:
        parts = path.split("/")
        for depth in range(1, len(parts) + 1):
            prefix = "/".join(parts[:depth])
            groups.setdefault(unicodedata.normalize("NFC", prefix).lower(), set()).add(prefix)

    clashes = []
    for group in groups.values():
        parents = {path.rpartition("/")[0] for path in group}
        if len(group) > 1 and len(parents) == 1:
            clashes.append(sorted(group))
    return sorted(clashes)


def hash_stream(stream: IO[bytes]) -> tuple[str, int]:
    """Read `stream` to the end and return its SHA-256 and length."""
    digest = hashlib.sha256()
    size = 0
    while chunk := stream.read(_CHUNK):
        digest.update(chunk)
        size += len(chunk)
    return digest.hexdigest(), size


def hash_file(path: Path) -> tuple[str, int]:
    with path.open("rb") as stream:
        return hash_stream(stream)
