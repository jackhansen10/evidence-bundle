import json
import os
from pathlib import Path

import pytest

from evidence_bundle.directory import seal, verify_directory
from evidence_bundle.manifest import MANIFEST_NAME, sha256
from evidence_bundle.model import BundleError, Kind, Problem
from evidence_bundle.tree import name_clashes

from .conftest import EVIDENCE, SEALED_AT, symlink_or_skip

NOT_FOUND = "Listed in the manifest but not found."


def test_seal_lists_every_file_with_its_hash(evidence: Path) -> None:
    manifest, data = seal(evidence, collector="Jack", created=SEALED_AT)

    assert (evidence / MANIFEST_NAME).read_bytes() == data
    assert [(entry.path, entry.size, entry.sha256) for entry in manifest.files] == [
        (path, len(content), sha256(content)) for path, content in sorted(EVIDENCE.items())
    ]
    assert manifest.created == SEALED_AT
    assert manifest.collector == "Jack"


def test_a_sealed_bundle_verifies(bundle: Path) -> None:
    result = verify_directory(bundle)
    assert result.ok
    assert result.problems == []
    assert result.manifest_sha256 == sha256((bundle / MANIFEST_NAME).read_bytes())


def test_changes_are_reported(bundle: Path) -> None:
    (bundle / "access-review.csv").write_bytes(
        EVIDENCE["access-review.csv"].replace(b"keep", b"drop")
    )
    (bundle / "aws/iam-users.json").write_bytes(b"{}\n")
    (bundle / "screenshots/mfa-policy.png").unlink()
    (bundle / "screenshots/notes.txt").write_text("added later")
    sealed_size = len(EVIDENCE["aws/iam-users.json"])

    assert verify_directory(bundle).problems == [
        Problem(Kind.CHANGED, "SHA-256 doesn't match the manifest.", "access-review.csv"),
        Problem(
            Kind.CHANGED, f"Size is 3 bytes; the manifest says {sealed_size}.", "aws/iam-users.json"
        ),
        Problem(Kind.MISSING, NOT_FOUND, "screenshots/mfa-policy.png"),
        Problem(Kind.EXTRA, "Not listed in the manifest.", "screenshots/notes.txt"),
    ]


def test_expected_digest_is_checked(bundle: Path) -> None:
    digest = sha256((bundle / MANIFEST_NAME).read_bytes())
    assert verify_directory(bundle, expect=f"sha256:{digest.upper()}").ok

    result = verify_directory(bundle, expect="0" * 64)
    assert [problem.kind for problem in result.problems] == [Kind.MANIFEST]


def test_an_edited_manifest_still_verifies_without_the_expected_digest(bundle: Path) -> None:
    """Which is why the digest has to be kept somewhere else."""
    (bundle / "access-review.csv").write_text("forged")
    doc = json.loads((bundle / MANIFEST_NAME).read_bytes())
    doc["files"][0].update(size=6, sha256=sha256(b"forged"))
    (bundle / MANIFEST_NAME).write_text(json.dumps(doc))

    assert verify_directory(bundle).ok
    assert not verify_directory(bundle, expect=sha256(b"the original manifest")).ok


def test_unsealed_directory_fails(evidence: Path) -> None:
    result = verify_directory(evidence)
    assert not result.ok
    assert result.problems[0].message == "There is no manifest.json, so this isn't a sealed bundle."


def test_corrupt_manifest_fails(bundle: Path) -> None:
    (bundle / MANIFEST_NAME).write_text("{")
    result = verify_directory(bundle)
    assert result.manifest is None
    assert result.problems[0].message.startswith("The manifest can't be used: not valid JSON")


def test_seal_refuses_to_replace_a_manifest_unless_asked(bundle: Path) -> None:
    with pytest.raises(BundleError, match="already sealed"):
        seal(bundle)
    (bundle / "late.txt").write_text("late")
    manifest, _ = seal(bundle, overwrite=True)
    assert "late.txt" in [entry.path for entry in manifest.files]


def test_seal_refuses_symbolic_links(evidence: Path) -> None:
    symlink_or_skip(evidence / "passwd", Path("/etc/passwd"))
    with pytest.raises(BundleError, match="passwd: it is a symbolic link"):
        seal(evidence)
    assert not (evidence / MANIFEST_NAME).exists()


def test_symbolic_link_added_after_sealing_is_reported(bundle: Path) -> None:
    symlink_or_skip(bundle / "aws/linked", bundle / "access-review.csv")
    message = "Can't be in a bundle because it is a symbolic link."
    assert verify_directory(bundle).problems == [Problem(Kind.UNSUPPORTED, message, "aws/linked")]


def test_manifest_that_is_a_symbolic_link_fails(bundle: Path, tmp_path: Path) -> None:
    elsewhere = tmp_path / "elsewhere.json"
    (bundle / MANIFEST_NAME).rename(elsewhere)
    symlink_or_skip(bundle / MANIFEST_NAME, elsewhere)
    assert [problem.kind for problem in verify_directory(bundle).problems] == [Kind.MANIFEST]


def test_seal_refuses_an_empty_directory(tmp_path: Path) -> None:
    with pytest.raises(BundleError, match="has no files to seal"):
        seal(tmp_path)


def add_case_variant(evidence: Path) -> None:
    """Add Access-Review.csv beside access-review.csv, or skip where the two would be one file."""
    (evidence / "Access-Review.csv").write_text("copy")
    if "Access-Review.csv" not in os.listdir(evidence):
        pytest.skip("this file system doesn't tell names apart by case")


def test_seal_refuses_names_that_differ_only_in_case(evidence: Path) -> None:
    add_case_variant(evidence)
    with pytest.raises(BundleError, match=r"Access-Review\.csv, access-review\.csv"):
        seal(evidence)
    assert not (evidence / MANIFEST_NAME).exists()


def test_clashing_names_can_be_excluded(evidence: Path) -> None:
    add_case_variant(evidence)
    manifest, _ = seal(evidence, exclude=["Access-Review.csv"])
    assert [entry.path for entry in manifest.files] == sorted(EVIDENCE)


def test_name_clashes() -> None:
    assert name_clashes(["a.csv", "b.csv", "aws/a.csv"]) == []
    assert name_clashes(["Report.csv", "report.csv", "REPORT.CSV"]) == [
        ["REPORT.CSV", "Report.csv", "report.csv"]
    ]
    # The manifest is listed alongside the evidence, so a file can't shadow it.
    assert name_clashes(["manifest.json", "Manifest.json"]) == [["Manifest.json", "manifest.json"]]
    # Composed and decomposed forms of the same name.
    composed, decomposed = "caf\u00e9.txt", "cafe\u0301.txt"
    assert name_clashes([composed, decomposed]) == [[decomposed, composed]]


def test_name_clashes_reports_clashing_directories_once() -> None:
    paths = ["AWS/users.json", "aws/users.json", "aws/roles.json", "aws/Roles.json"]
    assert name_clashes(paths) == [["AWS", "aws"], ["aws/Roles.json", "aws/roles.json"]]


def test_excluded_files_are_left_out_and_ignored_later(evidence: Path) -> None:
    (evidence / ".DS_Store").write_bytes(b"\0")
    (evidence / "aws/tmp").mkdir()
    (evidence / "aws/tmp/scratch.json").write_text("{}")

    manifest, _ = seal(evidence, exclude=[".DS_Store", "aws/tmp"])
    assert [entry.path for entry in manifest.files] == sorted(EVIDENCE)

    (evidence / "screenshots/.DS_Store").write_bytes(b"\0")
    assert verify_directory(evidence).ok


def test_exclude_pattern_with_a_slash_matches_the_whole_path(evidence: Path) -> None:
    (evidence / "notes.txt").write_text("root")
    (evidence / "aws/notes.txt").write_text("nested")

    manifest, _ = seal(evidence, exclude=["aws/*.txt"])
    paths = [entry.path for entry in manifest.files]
    assert "notes.txt" in paths
    assert "aws/notes.txt" not in paths
