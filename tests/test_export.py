from pathlib import Path

from evidence_bundle.directory import seal
from evidence_bundle.export import fedramp_evidence, oscal_back_matter
from evidence_bundle.manifest import MANIFEST_NAME, Manifest, sha256

from .conftest import EVIDENCE, SEALED_AT


def load(bundle: Path) -> tuple[Manifest, str]:
    data = (bundle / MANIFEST_NAME).read_bytes()
    return Manifest.from_bytes(data), sha256(data)


def test_oscal_resources_cite_every_file_by_hash(bundle: Path) -> None:
    manifest, digest = load(bundle)
    resources = oscal_back_matter(manifest, digest)["back-matter"]["resources"]

    assert resources[0]["title"] == "Evidence bundle manifest"
    assert resources[0]["rlinks"] == [
        {
            "href": "manifest.json",
            "media-type": "application/json",
            "hashes": [{"algorithm": "SHA-256", "value": digest}],
        }
    ]
    assert [resource["title"] for resource in resources[1:]] == sorted(EVIDENCE)
    png = resources[-1]["rlinks"][0]
    assert png["media-type"] == "image/png"
    assert png["hashes"][0]["value"] == sha256(EVIDENCE["screenshots/mfa-policy.png"])


def test_oscal_uuids_are_stable_and_unique(bundle: Path) -> None:
    manifest, digest = load(bundle)
    first = oscal_back_matter(manifest, digest)
    assert oscal_back_matter(manifest, digest) == first
    uuids = [resource["uuid"] for resource in first["back-matter"]["resources"]]
    assert len(set(uuids)) == len(uuids)


def test_oscal_media_type_of_a_compressed_file_is_the_compression(tmp_path: Path) -> None:
    for name in ("users.csv.gz", "audit.json.xz", "syslog.bz2", "config.tgz", "notes.txt.br"):
        (tmp_path / name).write_bytes(b"")
    manifest, data = seal(tmp_path, created=SEALED_AT)
    resources = oscal_back_matter(manifest, sha256(data))["back-matter"]["resources"]

    media_types = {
        resource["title"]: resource["rlinks"][0].get("media-type") for resource in resources[1:]
    }
    assert media_types == {
        "audit.json.xz": "application/x-xz",
        "config.tgz": "application/gzip",
        "notes.txt.br": None,
        "syslog.bz2": "application/x-bzip2",
        "users.csv.gz": "application/gzip",
    }


def test_oscal_links_can_be_absolute(tmp_path: Path) -> None:
    (tmp_path / "Q4 report.pdf").write_bytes(b"%PDF")
    manifest, data = seal(tmp_path, created=SEALED_AT)
    resources = oscal_back_matter(manifest, sha256(data), href_base="https://example.com/b/")[
        "back-matter"
    ]["resources"]
    assert resources[1]["rlinks"][0]["href"] == "https://example.com/b/Q4%20report.pdf"


def test_fedramp_evidence_pins_the_bundle(tmp_path: Path) -> None:
    (tmp_path / "users.json").write_text("[]")
    manifest, data = seal(tmp_path, description="IAM user export", created=SEALED_AT)
    digest = sha256(data)

    assert fedramp_evidence(
        manifest, digest, location="https://example.com/iam.tar.gz", evidence_type="Report"
    ) == {
        "evidenceType": "Report",
        "evidenceDescription": (
            "IAM user export. Evidence bundle of 1 file, sealed 2026-11-30 16:20 UTC. "
            f"Manifest SHA-256: {digest}."
        ),
        "evidenceLocation": "https://example.com/iam.tar.gz",
        "lastUpdated": "2026-11-30",
    }


def test_fedramp_evidence_without_a_description_or_type(bundle: Path) -> None:
    manifest, digest = load(bundle)
    evidence = fedramp_evidence(manifest, digest, location="https://example.com/b.tar.gz")
    assert list(evidence) == ["evidenceDescription", "evidenceLocation", "lastUpdated"]
    assert evidence["evidenceDescription"].startswith("Evidence bundle of 3 files")
