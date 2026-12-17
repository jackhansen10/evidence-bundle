"""Sealing a directory of evidence and verifying it later."""

from __future__ import annotations

import os
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from pathlib import Path

from . import __version__
from .manifest import MANIFEST_NAME, FileEntry, Manifest
from .model import BundleError, Kind, Problem, Result, check_manifest, compare
from .tree import hash_file, name_clashes, scan


def seal(
    root: Path,
    *,
    collector: str | None = None,
    description: str | None = None,
    ksis: Sequence[str] = (),
    controls: Sequence[str] = (),
    exclude: Sequence[str] = (),
    overwrite: bool = False,
    created: datetime | None = None,
) -> tuple[Manifest, bytes]:
    """Hash every file under `root` and write the manifest. Returns it and its bytes."""
    manifest_path = root / MANIFEST_NAME
    if manifest_path.exists() and not overwrite:
        raise BundleError(f"{root} is already sealed. Pass --overwrite to seal it again.")

    tree = scan(root, exclude)
    if tree.unsupported:
        lines = [f"  {path}: {reason}" for path, reason in sorted(tree.unsupported.items())]
        raise BundleError("\n".join([f"{root} has entries a bundle can't hold:", *lines]))
    if not tree.files:
        raise BundleError(f"{root} has no files to seal.")
    clashes = name_clashes([MANIFEST_NAME, *tree.files])
    if clashes:
        lines = [f"  {', '.join(group)}" for group in clashes]
        raise BundleError(
            "\n".join(
                [
                    f"{root} has names that macOS or Windows would treat as the same file:",
                    *lines,
                    "Rename or exclude them so the bundle can be copied to any system intact.",
                ]
            )
        )

    entries = []
    for path, file in tree.files.items():
        digest, size = hash_file(file)
        entries.append(FileEntry(path, size, digest))

    manifest = Manifest(
        id=str(uuid.uuid4()),
        created=(created or datetime.now(UTC)).replace(microsecond=0),
        files=tuple(sorted(entries, key=lambda entry: entry.path)),
        collector=collector,
        description=description,
        ksis=tuple(ksis),
        controls=tuple(controls),
        exclude=tuple(exclude),
        generator=f"evidence-bundle {__version__}",
    )
    data = manifest.to_bytes()
    _write_atomically(manifest_path, data)
    return manifest, data


def verify_directory(root: Path, *, expect: str | None = None) -> Result:
    """Check a sealed directory against its manifest and, if given, the expected digest."""
    manifest_path = root / MANIFEST_NAME
    if manifest_path.is_symlink():
        message = (
            f"{MANIFEST_NAME} is a symbolic link, so it can change without the bundle changing."
        )
        return Result(problems=[Problem(Kind.MANIFEST, message)])
    try:
        data: bytes | None = manifest_path.read_bytes()
    except FileNotFoundError:
        data = None

    result = check_manifest(data, expect)
    if result.manifest is None:
        return result

    tree = scan(root, result.manifest.exclude)
    sizes = {path: file.stat().st_size for path, file in tree.files.items()}
    result.problems += compare(
        result.manifest, sizes, lambda path: hash_file(tree.files[path])[0], tree.unsupported
    )
    return result


def read_manifest(root: Path) -> bytes:
    try:
        return (root / MANIFEST_NAME).read_bytes()
    except FileNotFoundError:
        raise BundleError(f"{root} has no {MANIFEST_NAME}. Seal it first.") from None


def _write_atomically(path: Path, data: bytes) -> None:
    """Replace `path` in one step, so a failure never leaves a half-written manifest."""
    temp = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    # Created like any other new file, so the umask decides who can read it. mkstemp
    # would make it readable by its owner only.
    fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0), 0o666)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
