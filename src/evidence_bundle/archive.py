"""Packing a sealed bundle into a reproducible .tar.gz, and verifying an archive in place.

Archives, tar or zip, are read in one pass and never extracted, so a hostile archive
can't write anywhere and a large one doesn't need disk space to check. A tar archive
can be read from a stream, such as a download piped to standard input.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import stat
import tarfile
import uuid
import zipfile
import zlib
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import IO, BinaryIO, NamedTuple

from .directory import read_manifest, verify_directory
from .manifest import MANIFEST_NAME, path_problem, sha256
from .model import BundleError, Kind, Problem, Result, check_manifest, compare
from .tree import hash_stream, is_excluded

# Real manifests are a few hundred bytes per file. Anything bigger isn't one, and isn't
# worth reading into memory to find out.
_MANIFEST_LIMIT = 64 << 20

# A zip's local file header, or the end record that is all an empty zip holds.
_ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06")

_MACOS_METADATA = "__MACOSX"

_READ_ERRORS = (tarfile.TarError, zipfile.BadZipFile, zlib.error, OSError, EOFError)

# An archive on disk, or one being read from a stream such as standard input.
Source = Path | io.BufferedReader


def pack(root: Path, out: Path, *, overwrite: bool = False) -> Result:
    """Verify the bundle at `root` and, if it verifies, write it to `out` as a .tar.gz.

    The archive holds the manifest and exactly the files it lists, under a directory
    named after `root`. Ownership, permissions and times are fixed (every file gets
    the time the bundle was sealed), so packing the same bundle twice gives the same
    bytes on the same Python build. The manifest's SHA-256 is still the bundle's
    identity: it survives repacking, and the archive's hash doesn't.
    """
    if out.exists() and not overwrite:
        raise BundleError(f"{out} already exists. Pass --overwrite to replace it.")
    if out.resolve().is_relative_to(root.resolve()):
        raise BundleError("Write the archive outside the bundle, or it becomes an extra file.")

    result = verify_directory(root)
    if not result.ok:
        return result
    assert result.manifest is not None
    data = read_manifest(root)
    if sha256(data) != result.manifest_sha256:
        raise BundleError(f"{MANIFEST_NAME} changed while it was being packed.")

    prefix = root.resolve().name or "bundle"
    mtime = int(result.manifest.created.timestamp())
    temp = out.with_name(f".{out.name}.{uuid.uuid4().hex}.tmp")
    try:
        # filename="" and mtime=0 keep the output name and the current time out of the
        # gzip header, which would otherwise make every archive different.
        with (
            temp.open("xb") as raw,
            gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as compressed,
            tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as tar,
        ):
            tar.addfile(_file_info(f"{prefix}/{MANIFEST_NAME}", len(data), mtime), io.BytesIO(data))
            for entry in result.manifest.files:
                info = _file_info(f"{prefix}/{entry.path}", entry.size, mtime)
                try:
                    with (root / entry.path).open("rb") as stream:
                        reader = _HashingReader(stream)
                        tar.addfile(info, reader)
                except OSError as exc:
                    raise BundleError(f"{entry.path} can't be packed: {exc}") from None
                if reader.sha256.hexdigest() != entry.sha256:
                    raise BundleError(f"{entry.path} changed while it was being packed.")
        os.replace(temp, out)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise
    return result


def verify_archive(source: Source, *, expect: str | None = None) -> Result:
    """Check a tar or zip archive of a bundle against its manifest without extracting it."""
    try:
        contents = _read(source)
    except _READ_ERRORS as exc:
        return Result(problems=[Problem(Kind.ARCHIVE, f"The archive can't be read: {exc}.")])

    result = check_manifest(contents.manifest, expect)
    if result.manifest is None:
        return result

    exclude = result.manifest.exclude
    files = {
        name: found for name, found in contents.files.items() if not is_excluded(name, exclude)
    }
    unsupported = {
        name: reason
        for name, reason in contents.unsupported.items()
        if not is_excluded(name, exclude)
    }
    sizes = {name: size for name, (_, size) in files.items()}
    result.problems += compare(result.manifest, sizes, lambda name: files[name][0], unsupported)
    return result


def read_archive_manifest(source: Source) -> bytes:
    name = source if isinstance(source, Path) else "The archive"
    try:
        contents = _read(source)
    except _READ_ERRORS as exc:
        raise BundleError(f"{name} can't be read: {exc}") from None
    if contents.manifest is None:
        raise BundleError(f"{name} has no {MANIFEST_NAME}, so it isn't a sealed bundle.")
    return contents.manifest


@dataclass
class _Contents:
    manifest: bytes | None = None
    # Paths relative to the bundle root, mapped to their SHA-256 and size.
    files: dict[str, tuple[str, int]] = field(default_factory=dict)
    unsupported: dict[str, str] = field(default_factory=dict)


def _read(source: Source) -> _Contents:
    """Hash every member of the archive in one pass and work out where the bundle is.

    The manifest is at the top level or inside a single top-level directory, which is
    how `pack`, `tar -czf bundle.tar.gz bundle/` and zipping a folder all lay it out.
    """
    files: dict[str, tuple[str, int]] = {}
    manifests: dict[str, bytes] = {}
    unsupported: dict[str, str] = {}
    # Paths that could escape the bundle are reported as they appear in the archive.
    invalid: dict[str, str] = {}
    names: set[str] = set()

    for member in _members(source):
        name = _normalize(member.name)
        if not name:
            continue
        problem = path_problem(name)
        if problem:
            invalid[name] = problem
            continue
        if name in names:
            unsupported[name] = "it appears more than once in the archive"
            continue
        names.add(name)
        if member.unsupported:
            unsupported[name] = member.unsupported
        elif member.stream is None:
            continue  # A directory.
        elif _could_be_manifest(name) and member.size <= _MANIFEST_LIMIT:
            manifests[name] = data = member.stream.read()
            files[name] = (sha256(data), len(data))
        else:
            files[name] = hash_stream(member.stream)

    contents = _Contents()
    prefix = _bundle_prefix(names, manifests)
    if prefix is None:
        return contents
    contents.manifest = manifests[f"{prefix}{MANIFEST_NAME}"]
    for name, found in files.items():
        relative = name.removeprefix(prefix)
        if relative != MANIFEST_NAME:
            contents.files[relative] = found
    contents.unsupported = {
        name.removeprefix(prefix): reason for name, reason in unsupported.items()
    }
    contents.unsupported.update(invalid)
    return contents


class _Member(NamedTuple):
    name: str
    # None for directories and unsupported entries.
    stream: IO[bytes] | None
    size: int
    unsupported: str | None = None


def _members(source: Source) -> Iterator[_Member]:
    """Yield the entries of a tar or zip archive in order, each open until the next.

    A path is opened once, so a tar archive can still be read from a named pipe.
    """
    if isinstance(source, Path):
        with source.open("rb") as raw:
            yield from _members(raw)
    elif source.peek(4)[:4] in _ZIP_MAGIC:
        # The list of a zip's entries is at its end, so reading one means seeking.
        if not _can_seek(source):
            raise zipfile.BadZipFile("a zip archive can't be read from a pipe. Save it to a file")
        yield from _zip_members(source)
    else:
        yield from _tar_members(source)


def _can_seek(stream: io.BufferedReader) -> bool:
    """Whether the stream can be read in any order, as a zip has to be.

    Seeking a pipe on Windows doesn't fail, so seekable() is true for one there. A
    stream backed by a file descriptor only counts if that is a regular file.
    """
    try:
        fd = stream.fileno()
    except OSError:  # A stream held in memory has no descriptor.
        return stream.seekable()
    return stream.seekable() and stat.S_ISREG(os.fstat(fd).st_mode)


def _tar_members(raw: BinaryIO) -> Iterator[_Member]:
    with tarfile.open(fileobj=raw, mode="r|*") as tar:
        for member in tar:
            if member.isdir():
                yield _Member(member.name, None, 0)
            elif member.isfile():
                yield _Member(member.name, tar.extractfile(member), member.size)
            else:
                yield _Member(member.name, None, 0, f"it is {_describe(member)}")


def _zip_members(raw: BinaryIO) -> Iterator[_Member]:
    with zipfile.ZipFile(raw) as archive:
        for info in archive.infolist():
            # zipfile turns backslashes into slashes only on Windows, and cuts names at
            # a NUL. Older Windows tools write backslashes, so read them the same way
            # everywhere, and leave a NUL in for path_problem to refuse.
            name = info.orig_filename.replace("\\", "/")
            if _is_macos_metadata(name):
                continue
            # Only zips made on Unix keep the file's mode, in the top 16 bits.
            mode = info.external_attr >> 16 if info.create_system == 3 else 0
            if name.endswith("/") or stat.S_ISDIR(mode):
                yield _Member(name, None, 0)
            elif stat.S_ISLNK(mode):
                yield _Member(name, None, 0, "it is a symbolic link")
            elif stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                yield _Member(name, None, 0, "it is not a regular file or directory")
            elif info.flag_bits & 0x1:
                raise zipfile.BadZipFile(
                    "it is password-protected. Unzip it with the password and verify the folder"
                )
            else:
                try:
                    stream = archive.open(info)
                except (NotImplementedError, RuntimeError):
                    # Windows Explorer uses Deflate64 for large files, which zipfile lacks.
                    message = f"{name} is compressed with a method Python can't read"
                    raise zipfile.BadZipFile(message) from None
                with stream:
                    yield _Member(name, stream, info.file_size)


def _is_macos_metadata(name: str) -> bool:
    """Whether `name` is an AppleDouble file that Finder's Compress adds under __MACOSX.

    They carry resource forks and extended attributes. Anything else under __MACOSX is
    treated like any other entry.
    """
    top, _, rest = name.partition("/")
    if top != _MACOS_METADATA or path_problem(name.rstrip("/")):
        return False
    return not rest or name.endswith("/") or rest.rpartition("/")[2].startswith("._")


def _bundle_prefix(names: set[str], manifests: dict[str, bytes]) -> str | None:
    if MANIFEST_NAME in manifests:
        return ""
    tops = {name.partition("/")[0] for name in names}
    if len(tops) == 1:
        prefix = f"{tops.pop()}/"
        if f"{prefix}{MANIFEST_NAME}" in manifests:
            return prefix
    return None


def _normalize(name: str) -> str:
    """Drop the "./" and trailing slashes that tar adds, which don't change the path."""
    name = name.rstrip("/")
    while name.startswith("./"):
        name = name[2:]
    return "" if name == "." else name


def _could_be_manifest(name: str) -> bool:
    return name == MANIFEST_NAME or (name.count("/") == 1 and name.endswith(f"/{MANIFEST_NAME}"))


def _describe(member: tarfile.TarInfo) -> str:
    if member.issym():
        return "a symbolic link"
    if member.islnk():
        return "a hard link"
    return "not a regular file or directory"


def _file_info(name: str, size: int, mtime: int) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mtime = mtime
    info.mode = 0o644
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


class _HashingReader(io.RawIOBase):
    """Hashes what tarfile reads, to catch a file that changes after it's verified."""

    def __init__(self, stream: BinaryIO) -> None:
        super().__init__()
        self._stream = stream
        self.sha256 = hashlib.sha256()

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1, /) -> bytes:
        data = self._stream.read(size)
        self.sha256.update(data)
        return data
