from __future__ import annotations

import os
from datetime import UTC, datetime
from pathlib import Path

import pytest

from evidence_bundle.directory import seal

SEALED_AT = datetime(2026, 11, 30, 16, 20, tzinfo=UTC)

EVIDENCE = {
    "access-review.csv": b"user,role,reviewer,decision\nalice,admin,bob,keep\n",
    "aws/iam-users.json": b'{"users": [{"name": "alice", "mfa": true}]}\n',
    "screenshots/mfa-policy.png": bytes(range(256)) * 4,
}


@pytest.fixture
def evidence(tmp_path: Path) -> Path:
    """An unsealed directory of evidence files."""
    root = tmp_path / "access-review-2026-11"
    for name, content in EVIDENCE.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content)
    return root


@pytest.fixture
def bundle(evidence: Path) -> Path:
    """The same directory, sealed."""
    seal(evidence, ksis=["KSI-IAM-APM"], created=SEALED_AT)
    return evidence


def symlink_or_skip(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except OSError as exc:  # Windows without Developer Mode
        pytest.skip(f"can't create symbolic links here: {exc}")
