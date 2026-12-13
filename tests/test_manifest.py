import json
import re
from datetime import UTC, datetime
from typing import Any

import pytest

from evidence_bundle.manifest import FileEntry, Manifest, ManifestError, path_problem

DIGEST = "a" * 64


def manifest_doc(**changes: Any) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "format": "evidence-bundle/1",
        "id": "6f2a3c4e-8d1b-4b7a-9c35-0e2f5d7a1b90",
        "created": "2026-11-30T16:20:00Z",
        "files": [{"path": "logs/app.log", "size": 12, "sha256": DIGEST}],
    }
    doc.update(changes)
    return doc


def parse(doc: dict[str, Any]) -> Manifest:
    return Manifest.from_bytes(json.dumps(doc).encode())


def test_round_trip_gives_identical_bytes() -> None:
    manifest = Manifest(
        id="6f2a3c4e-8d1b-4b7a-9c35-0e2f5d7a1b90",
        created=datetime(2026, 11, 30, 16, 20, tzinfo=UTC),
        files=(FileEntry("café/menu.txt", 3, DIGEST),),
        collector="Jack Hansen",
        ksis=("KSI-IAM-APM",),
    )
    data = manifest.to_bytes()
    assert Manifest.from_bytes(data) == manifest
    assert Manifest.from_bytes(data).to_bytes() == data
    assert "café/menu.txt" in data.decode()  # Paths stay readable, not \u-escaped.


def test_empty_optional_fields_are_left_out() -> None:
    doc = json.loads(parse(manifest_doc()).to_bytes())
    assert list(doc) == ["format", "id", "created", "files"]


def test_created_is_read_as_utc() -> None:
    manifest = parse(manifest_doc(created="2026-11-30T10:20:00-06:00"))
    assert manifest.created == datetime(2026, 11, 30, 16, 20, tzinfo=UTC)


@pytest.mark.parametrize(
    ("changes", "message"),
    [
        ({"format": "evidence-bundle/2"}, "unsupported format"),
        ({"id": "not-a-uuid"}, "is not a UUID"),
        ({"created": "2026-11-30T16:20:00"}, "is not a timestamp with a time zone"),
        ({"format": None}, "unsupported format None"),
        ({"files": {}}, '"files" is not a list'),
        ({"files": [{"path": "a", "size": True, "sha256": DIGEST}]}, "files[0].size"),
        ({"files": [{"path": "a", "size": -1, "sha256": DIGEST}]}, "files[0].size"),
        ({"files": [{"path": "a", "size": 1, "sha256": DIGEST.upper()}]}, "files[0].sha256"),
        ({"files": [{"path": "manifest.json", "size": 1, "sha256": DIGEST}]}, "can't list itself"),
        ({"ksis": ["IAM-APM"]}, "is not a KSI ID"),
        ({"controls": [""]}, "only non-empty strings"),
    ],
)
def test_invalid_manifests_are_rejected(changes: dict[str, Any], message: str) -> None:
    with pytest.raises(ManifestError, match=re.escape(message)):
        parse(manifest_doc(**changes))


def test_duplicate_paths_are_rejected() -> None:
    entry = {"path": "a.txt", "size": 1, "sha256": DIGEST}
    with pytest.raises(ManifestError, match=re.escape('"a.txt" is listed more than once')):
        parse(manifest_doc(files=[entry, entry]))


def test_invalid_json_is_rejected() -> None:
    with pytest.raises(ManifestError, match="not valid JSON"):
        Manifest.from_bytes(b'{"format": ')


@pytest.mark.parametrize(
    "path",
    ["", "/etc/passwd", "../outside", "a/../../b", "a//b", "./a", "a\\b", "C:evil", "tab\there"],
)
def test_paths_that_could_escape_or_confuse_are_refused(path: str) -> None:
    assert path_problem(path) is not None


@pytest.mark.parametrize("path", ["a", "logs/2026-11/app.log", "has space.txt", "...", "a..b"])
def test_ordinary_paths_are_allowed(path: str) -> None:
    assert path_problem(path) is None
