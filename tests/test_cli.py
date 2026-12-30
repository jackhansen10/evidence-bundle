import io
import json
from collections.abc import Callable
from pathlib import Path

import pytest

from evidence_bundle.archive import pack
from evidence_bundle.cli import main
from evidence_bundle.manifest import MANIFEST_NAME, sha256


def run(capsys: pytest.CaptureFixture[str], *args: str | Path) -> tuple[int, str, str]:
    code = main([str(arg) for arg in args])
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_seal_then_verify(capsys: pytest.CaptureFixture[str], evidence: Path) -> None:
    code, out, _ = run(capsys, "seal", evidence, "--ksi", "KSI-IAM-APM", "--control", "AC-2")
    digest = sha256((evidence / MANIFEST_NAME).read_bytes())
    assert code == 0
    assert out == f"Sealed 3 files (1.1 kB) in {evidence}.\nManifest SHA-256: {digest}\n"

    code, out, _ = run(capsys, "verify", evidence, "--expect", digest)
    assert code == 0
    assert out == f"Verified 3 files (1.1 kB) in {evidence}.\nManifest SHA-256: {digest}\n"


def test_verify_accepts_a_prefixed_upper_case_digest(
    capsys: pytest.CaptureFixture[str], bundle: Path
) -> None:
    digest = sha256((bundle / MANIFEST_NAME).read_bytes())
    code, out, _ = run(capsys, "verify", bundle, "--expect", f"sha256:{digest.upper()}")
    assert code == 0
    assert out.endswith(f"Manifest SHA-256: {digest}\n")


@pytest.mark.parametrize(
    "mangle",
    [
        # Copied from an exported evidenceDescription, which ends the sentence after it.
        lambda digest: f"{digest}.",
        lambda digest: digest[:40],
        lambda digest: digest[:63],
        lambda digest: "",
    ],
)
def test_verify_rejects_a_malformed_digest(
    capsys: pytest.CaptureFixture[str], bundle: Path, mangle: Callable[[str], str]
) -> None:
    digest = sha256((bundle / MANIFEST_NAME).read_bytes())
    with pytest.raises(SystemExit) as exc:
        main(["verify", str(bundle), "--expect", mangle(digest)])
    assert exc.value.code == 2
    assert "is not a SHA-256 digest of 64 hex digits" in capsys.readouterr().err


def test_verify_failure(capsys: pytest.CaptureFixture[str], bundle: Path) -> None:
    (bundle / "aws/iam-users.json").unlink()
    code, out, _ = run(capsys, "verify", bundle)
    assert code == 1
    assert out == (
        "missing     aws/iam-users.json: Listed in the manifest but not found.\n"
        f"{bundle} failed verification: 1 problem.\n"
    )


def test_verify_json(capsys: pytest.CaptureFixture[str], bundle: Path) -> None:
    (bundle / "extra.txt").write_text("x")
    code, out, _ = run(capsys, "verify", bundle, "--format", "json")
    report = json.loads(out)
    assert code == 1
    assert report["verified"] is False
    assert report["files"] == 3
    assert report["problems"] == [
        {"kind": "extra", "path": "extra.txt", "message": "Not listed in the manifest."}
    ]


def test_pack_and_verify_the_archive(
    capsys: pytest.CaptureFixture[str], bundle: Path, tmp_path: Path
) -> None:
    archive = tmp_path / "bundle.tar.gz"
    code, out, _ = run(capsys, "pack", bundle, "-o", archive)
    assert code == 0
    assert out.startswith(f"Packed 3 files (1.1 kB) from {bundle} into {archive}.\n")
    assert run(capsys, "verify", archive)[0] == 0


def test_pack_failure_goes_to_stderr(
    capsys: pytest.CaptureFixture[str], bundle: Path, tmp_path: Path
) -> None:
    (bundle / "access-review.csv").write_text("changed")
    code, out, err = run(capsys, "pack", bundle, "-o", tmp_path / "bundle.tar.gz")
    assert code == 1
    assert out == ""
    assert "changed     access-review.csv:" in err


def test_show(capsys: pytest.CaptureFixture[str], bundle: Path) -> None:
    code, out, _ = run(capsys, "show", bundle)
    assert code == 0
    assert "Sealed:           2026-11-30T16:20:00Z\n" in out
    assert "KSIs:             KSI-IAM-APM\n" in out
    assert "Files:            3 (1.1 kB)\n" in out
    assert out.endswith("   1.0 kB  screenshots/mfa-policy.png\n")


def test_export_fedramp(capsys: pytest.CaptureFixture[str], bundle: Path) -> None:
    code, out, _ = run(
        capsys, "export", bundle, "--format", "fedramp", "--location", "https://example.com/b.tgz"
    )
    assert code == 0
    assert json.loads(out)["evidenceLocation"] == "https://example.com/b.tgz"


def test_export_fedramp_needs_a_location(capsys: pytest.CaptureFixture[str], bundle: Path) -> None:
    code, _, err = run(capsys, "export", bundle, "--format", "fedramp")
    assert code == 2
    assert "needs --location" in err


def test_export_refuses_a_bundle_that_does_not_verify(
    capsys: pytest.CaptureFixture[str], bundle: Path
) -> None:
    (bundle / "access-review.csv").unlink()
    code, out, err = run(capsys, "export", bundle, "--format", "oscal")
    assert code == 1
    assert out == ""
    assert "failed verification" in err


def test_export_with_the_recorded_digest(capsys: pytest.CaptureFixture[str], bundle: Path) -> None:
    digest = sha256((bundle / MANIFEST_NAME).read_bytes())
    code, out, _ = run(capsys, "export", bundle, "--format", "oscal", "--expect", digest)
    assert code == 0
    resources = json.loads(out)["back-matter"]["resources"]
    assert resources[0]["rlinks"][0]["hashes"][0]["value"] == digest


def test_export_refuses_a_bundle_sealed_again(
    capsys: pytest.CaptureFixture[str], bundle: Path
) -> None:
    recorded = sha256((bundle / MANIFEST_NAME).read_bytes())
    (bundle / "access-review.csv").write_bytes(b"user,role,reviewer,decision\n")
    main(["seal", str(bundle), "--overwrite"])
    capsys.readouterr()

    code, out, err = run(
        capsys,
        "export",
        bundle,
        "--format",
        "fedramp",
        "--location",
        "https://example.com/b.tgz",
        "--expect",
        recorded,
    )
    assert code == 1
    assert out == ""
    assert f"not the expected {recorded}" in err


def test_errors_exit_two(capsys: pytest.CaptureFixture[str], bundle: Path) -> None:
    code, _, err = run(capsys, "seal", bundle)
    assert code == 2
    assert err.startswith("evidence-bundle: error: ")
    assert "already sealed" in err


@pytest.mark.parametrize(
    "args",
    [
        ["seal", "no-such-directory"],
        ["seal", ".", "--ksi", "iam-apm"],
        ["verify", "no-such-bundle"],
        ["export", ".", "--format", "fedramp", "--location", "example.com/b.tgz"],
        ["export", ".", "--format", "oscal", "--expect", "not-a-digest"],
    ],
)
def test_usage_errors_exit_two(args: list[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(args)
    assert exc.value.code == 2


def test_verify_and_export_read_an_archive_from_standard_input(
    capsys: pytest.CaptureFixture[str],
    monkeypatch: pytest.MonkeyPatch,
    bundle: Path,
    tmp_path: Path,
) -> None:
    archive = tmp_path / "bundle.tar.gz"
    pack(bundle, archive)
    digest = sha256((bundle / MANIFEST_NAME).read_bytes())

    def stdin() -> None:
        stream = io.BufferedReader(io.BytesIO(archive.read_bytes()))
        monkeypatch.setattr("sys.stdin", io.TextIOWrapper(stream))

    stdin()
    code, out, _ = run(capsys, "verify", "-", "--expect", digest)
    assert code == 0
    assert out == f"Verified 3 files (1.1 kB) in standard input.\nManifest SHA-256: {digest}\n"

    stdin()
    location = "https://example.com/b.tgz"
    code, out, _ = run(capsys, "export", "-", "--format", "fedramp", "--location", location)
    assert code == 0
    assert digest in json.loads(out)["evidenceDescription"]


def test_empty_standard_input_fails(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.stdin", io.TextIOWrapper(io.BufferedReader(io.BytesIO(b""))))
    code, out, _ = run(capsys, "verify", "-")
    assert code == 1
    assert out.endswith("standard input failed verification: 1 problem.\n")
