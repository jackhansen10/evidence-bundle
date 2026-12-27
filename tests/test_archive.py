import io
import os
import stat
import sys
import tarfile
import threading
import zipfile
from pathlib import Path

import pytest

from evidence_bundle.archive import pack, read_archive_manifest, verify_archive
from evidence_bundle.directory import seal
from evidence_bundle.manifest import MANIFEST_NAME, sha256
from evidence_bundle.model import BundleError, Kind, Problem

from .conftest import EVIDENCE

NOT_FOUND = "Listed in the manifest but not found."

# Offsets into a zip central directory record, and a compression method zipfile lacks.
_FLAGS, _METHOD = 8, 10
_DEFLATE64 = 9


def test_packed_bundle_verifies(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "bundle.tar.gz"
    assert pack(bundle, archive).ok

    result = verify_archive(archive)
    assert result.ok
    assert result.manifest_sha256 == sha256((bundle / MANIFEST_NAME).read_bytes())


def test_archive_layout(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "bundle.tar.gz"
    pack(bundle, archive)

    with tarfile.open(archive) as tar:
        members = tar.getmembers()
    assert [member.name for member in members] == [
        f"{bundle.name}/{name}" for name in [MANIFEST_NAME, *sorted(EVIDENCE)]
    ]
    assert {(member.mode, member.uid, member.uname) for member in members} == {(0o644, 0, "")}


def test_packing_is_reproducible(bundle: Path, tmp_path: Path) -> None:
    first, second = tmp_path / "first.tar.gz", tmp_path / "second.tar.gz"
    pack(bundle, first)
    (bundle / "aws/iam-users.json").touch()  # A new mtime mustn't change the archive.
    pack(bundle, second)
    assert first.read_bytes() == second.read_bytes()


def test_pack_refuses_a_bundle_that_does_not_verify(bundle: Path, tmp_path: Path) -> None:
    (bundle / "extra.txt").write_text("not sealed")
    archive = tmp_path / "bundle.tar.gz"

    result = pack(bundle, archive)
    assert result.problems == [Problem(Kind.EXTRA, "Not listed in the manifest.", "extra.txt")]
    assert not archive.exists()


def test_pack_refuses_to_write_inside_the_bundle(bundle: Path) -> None:
    with pytest.raises(BundleError, match="outside the bundle"):
        pack(bundle, bundle / "bundle.tar.gz")


def test_pack_refuses_to_overwrite_unless_asked(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "bundle.tar.gz"
    archive.write_text("keep me")
    with pytest.raises(BundleError, match="already exists"):
        pack(bundle, archive)
    assert pack(bundle, archive, overwrite=True).ok


def test_archive_made_with_tar_verifies(bundle: Path, tmp_path: Path) -> None:
    """Archives from `tar -czf x.tar.gz dir/` include directory entries and work too."""
    archive = tmp_path / "by-hand.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(bundle, arcname=bundle.name)
    assert verify_archive(archive).ok


def test_archive_with_manifest_at_the_top_level_verifies(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "flat.tar"
    with tarfile.open(archive, "w") as tar:
        tar.add(bundle, arcname=".")
    assert verify_archive(archive).ok


def test_exclude_patterns_apply_to_archives(evidence: Path, tmp_path: Path) -> None:
    seal(evidence, exclude=["scratch", ".DS_Store"])
    (evidence / "scratch").mkdir()
    (evidence / "scratch/notes.txt").write_text("not evidence")
    (evidence / "aws/.DS_Store").write_bytes(b"\0")
    archive = tmp_path / "by-hand.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(evidence, arcname=evidence.name)
    assert verify_archive(archive).ok


def test_tampered_archive_fails(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "tampered.tar"
    with tarfile.open(archive, "w") as tar:
        for path in sorted(bundle.rglob("*")):
            name = path.relative_to(bundle).as_posix()
            if path.is_dir() or name == "screenshots/mfa-policy.png":
                continue
            data = b"forged" if name == "access-review.csv" else path.read_bytes()
            _add(tar, name, data)
        _add(tar, "aws/extra.json", b"{}")
    sealed_size = len(EVIDENCE["access-review.csv"])

    assert verify_archive(archive).problems == [
        Problem(
            Kind.CHANGED, f"Size is 6 bytes; the manifest says {sealed_size}.", "access-review.csv"
        ),
        Problem(Kind.MISSING, NOT_FOUND, "screenshots/mfa-policy.png"),
        Problem(Kind.EXTRA, "Not listed in the manifest.", "aws/extra.json"),
    ]


def test_links_duplicates_and_escaping_paths_are_reported(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "hostile.tar"
    with tarfile.open(archive, "w") as tar:
        tar.add(bundle, arcname="b")
        _add(tar, "b/access-review.csv", b"second copy")
        link = tarfile.TarInfo("b/passwd")
        link.type = tarfile.SYMTYPE
        link.linkname = "/etc/passwd"
        tar.addfile(link)
        _add(tar, "b/../outside.txt", b"escape")

    problems = verify_archive(archive).problems
    assert {(problem.kind, problem.path, problem.message) for problem in problems} == {
        (
            Kind.UNSUPPORTED,
            "access-review.csv",
            "Can't be in a bundle because it appears more than once in the archive.",
        ),
        (Kind.UNSUPPORTED, "passwd", "Can't be in a bundle because it is a symbolic link."),
        (
            Kind.UNSUPPORTED,
            "b/../outside.txt",
            """Can't be in a bundle because the path has an empty, "." or ".." segment.""",
        ),
    }


def test_archive_without_a_manifest_fails(evidence: Path, tmp_path: Path) -> None:
    archive = tmp_path / "unsealed.tar.gz"
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(evidence, arcname=evidence.name)
    result = verify_archive(archive)
    assert [problem.kind for problem in result.problems] == [Kind.MANIFEST]
    with pytest.raises(BundleError, match=r"has no manifest\.json"):
        read_archive_manifest(archive)


def test_damaged_archive_fails(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "bundle.tar.gz"
    pack(bundle, archive)
    truncated = tmp_path / "truncated.tar.gz"
    truncated.write_bytes(archive.read_bytes()[:-200])

    result = verify_archive(truncated)
    assert [problem.kind for problem in result.problems] == [Kind.ARCHIVE]


def test_file_that_is_not_an_archive_fails(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("just text")
    assert [problem.kind for problem in verify_archive(path).problems] == [Kind.ARCHIVE]


def test_zipped_bundle_verifies(bundle: Path, tmp_path: Path) -> None:
    """Zipped with its folder, and with the __MACOSX metadata Finder adds."""
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zipped:
        for path in sorted(bundle.rglob("*")):
            zipped.write(path, f"{bundle.name}/{path.relative_to(bundle).as_posix()}")
        zipped.writestr(f"__MACOSX/{bundle.name}/._access-review.csv", b"resource fork")

    result = verify_archive(archive)
    assert result.ok
    assert result.manifest_sha256 == sha256((bundle / MANIFEST_NAME).read_bytes())
    assert read_archive_manifest(archive) == (bundle / MANIFEST_NAME).read_bytes()


def test_tampered_zip_fails(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "tampered.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        for path in sorted(bundle.rglob("*")):
            name = path.relative_to(bundle).as_posix()
            if path.is_file() and name != "screenshots/mfa-policy.png":
                data = b"forged" if name == "access-review.csv" else path.read_bytes()
                zipped.writestr(name, data)
        zipped.writestr("aws/extra.json", b"{}")
    sealed_size = len(EVIDENCE["access-review.csv"])

    assert verify_archive(archive).problems == [
        Problem(
            Kind.CHANGED, f"Size is 6 bytes; the manifest says {sealed_size}.", "access-review.csv"
        ),
        Problem(Kind.MISSING, NOT_FOUND, "screenshots/mfa-policy.png"),
        Problem(Kind.EXTRA, "Not listed in the manifest.", "aws/extra.json"),
    ]


def test_zip_links_duplicates_and_escaping_paths_are_reported(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "hostile.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        for path in sorted(bundle.rglob("*")):
            if path.is_file():
                zipped.write(path, path.relative_to(bundle).as_posix())
        with pytest.warns(UserWarning, match="Duplicate name"):
            zipped.writestr("access-review.csv", b"second copy")
        link = zipfile.ZipInfo("passwd")
        link.create_system = 3  # Unix, so the mode bits count wherever the test runs
        link.external_attr = (stat.S_IFLNK | 0o777) << 16
        zipped.writestr(link, "/etc/passwd")
        zipped.writestr("../outside.txt", b"escape")

    problems = verify_archive(archive).problems
    assert {(problem.kind, problem.path, problem.message) for problem in problems} == {
        (
            Kind.UNSUPPORTED,
            "access-review.csv",
            "Can't be in a bundle because it appears more than once in the archive.",
        ),
        (Kind.UNSUPPORTED, "passwd", "Can't be in a bundle because it is a symbolic link."),
        (
            Kind.UNSUPPORTED,
            "../outside.txt",
            """Can't be in a bundle because the path has an empty, "." or ".." segment.""",
        ),
    }


def test_encrypted_zip_fails(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "encrypted.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.write(bundle / MANIFEST_NAME, MANIFEST_NAME)
        zipped.writestr("access-review.csv", b"ciphertext")
    _edit_central_record(archive, "access-review.csv", _FLAGS, 0x1)

    assert verify_archive(archive).problems == [
        Problem(
            Kind.ARCHIVE,
            "The archive can't be read: it is password-protected. "
            "Unzip it with the password and verify the folder.",
        )
    ]


def test_zip_python_cannot_decompress_fails(bundle: Path, tmp_path: Path) -> None:
    """Windows Explorer zips large files with Deflate64, which zipfile can't decompress."""
    archive = tmp_path / "deflate64.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        for path in sorted(bundle.rglob("*")):
            if path.is_file():
                zipped.write(path, path.relative_to(bundle).as_posix())
    _edit_central_record(archive, "access-review.csv", _METHOD, _DEFLATE64)

    assert verify_archive(archive).problems == [
        Problem(
            Kind.ARCHIVE,
            "The archive can't be read: "
            "access-review.csv is compressed with a method Python can't read.",
        )
    ]


def test_zip_with_backslash_separators_verifies(bundle: Path, tmp_path: Path) -> None:
    """Older Windows tools, such as PowerShell 5's Compress-Archive, write backslashes."""
    archive = tmp_path / "powershell.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        for path in sorted(bundle.rglob("*")):
            if path.is_file():
                name = f"{bundle.name}/{path.relative_to(bundle).as_posix()}"
                zipped.writestr(name.replace("/", "\\"), path.read_bytes())
    assert verify_archive(archive).ok


def test_only_apple_double_files_are_skipped_under_macosx(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.write(bundle / MANIFEST_NAME, MANIFEST_NAME)
        for name, data in EVIDENCE.items():
            zipped.writestr(name, data)
        zipped.writestr("__MACOSX/._access-review.csv", b"resource fork")
        zipped.writestr("__MACOSX/payload.exe", b"not metadata")

    assert verify_archive(archive).problems == [
        Problem(Kind.EXTRA, "Not listed in the manifest.", "__MACOSX/payload.exe")
    ]


def test_archive_can_be_read_from_a_pipe(bundle: Path, tmp_path: Path) -> None:
    if sys.platform == "win32":
        pytest.skip("Windows has no named pipes")
    archive = tmp_path / "bundle.tar.gz"
    pack(bundle, archive)
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    writer = threading.Thread(target=lambda: pipe.write_bytes(archive.read_bytes()))
    writer.start()
    try:
        assert verify_archive(pipe).ok
    finally:
        writer.join()


def test_zip_can_be_read_from_a_seekable_stream(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        for path in sorted(bundle.rglob("*")):
            zipped.write(path, path.relative_to(bundle).as_posix())

    assert verify_archive(io.BufferedReader(io.BytesIO(archive.read_bytes()))).ok
    # A file redirected to standard input, as with `< bundle.zip`.
    with archive.open("rb") as redirected:
        assert verify_archive(redirected).ok


def test_zip_cannot_be_read_from_a_pipe(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.write(bundle / MANIFEST_NAME, MANIFEST_NAME)
    read_end, write_end = os.pipe()
    with open(write_end, "wb") as writer:
        writer.write(archive.read_bytes())
    with open(read_end, "rb") as reader:
        result = verify_archive(reader)

    assert result.problems == [
        Problem(
            Kind.ARCHIVE,
            "The archive can't be read: a zip archive can't be read from a pipe. "
            "Save it to a file.",
        )
    ]


def test_damaged_zip_fails(bundle: Path, tmp_path: Path) -> None:
    archive = tmp_path / "bundle.zip"
    with zipfile.ZipFile(archive, "w") as zipped:
        zipped.write(bundle / MANIFEST_NAME, MANIFEST_NAME)
    truncated = tmp_path / "truncated.zip"
    truncated.write_bytes(archive.read_bytes()[:-30])

    result = verify_archive(truncated)
    assert [problem.kind for problem in result.problems] == [Kind.ARCHIVE]


def _edit_central_record(archive: Path, name: str, offset: int, value: int) -> None:
    """Set one byte of an entry's central directory record, to write what zipfile won't.

    zipfile lists entries from these records. Their fields are little-endian, so
    `offset` points at a field's low byte.
    """
    data = bytearray(archive.read_bytes())
    # The first copy of the name after the central directory starts is the name field
    # of the entry's record there, 46 bytes in.
    record = data.index(name.encode(), data.index(b"PK\x01\x02")) - 46
    data[record + offset] = value
    archive.write_bytes(data)


def _add(tar: tarfile.TarFile, name: str, data: bytes) -> None:
    info = tarfile.TarInfo(name)
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))
