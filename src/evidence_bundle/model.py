"""What a verification finds, and the comparison shared by directories and archives."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from enum import StrEnum

from .manifest import MANIFEST_NAME, Manifest, ManifestError, sha256


class BundleError(Exception):
    """A bundle can't be sealed, read or packed. The message says why."""


class Kind(StrEnum):
    ARCHIVE = "archive"
    MANIFEST = "manifest"
    CHANGED = "changed"
    MISSING = "missing"
    EXTRA = "extra"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True)
class Problem:
    kind: Kind
    message: str
    path: str | None = None


@dataclass
class Result:
    manifest: Manifest | None = None
    manifest_sha256: str | None = None
    problems: list[Problem] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return self.manifest is not None and not self.problems


def check_manifest(data: bytes | None, expect: str | None) -> Result:
    """Parse the manifest's bytes and compare their SHA-256 with the expected one."""
    if data is None:
        problem = f"There is no {MANIFEST_NAME}, so this isn't a sealed bundle."
        return Result(problems=[Problem(Kind.MANIFEST, problem)])

    result = Result(manifest_sha256=sha256(data))
    if expect is not None and normalize_digest(expect) != result.manifest_sha256:
        result.problems.append(
            Problem(
                Kind.MANIFEST,
                f"The manifest's SHA-256 is {result.manifest_sha256}, not the expected {expect}.",
            )
        )
    try:
        result.manifest = Manifest.from_bytes(data)
    except ManifestError as exc:
        result.problems.append(Problem(Kind.MANIFEST, f"The manifest can't be used: {exc}."))
    return result


def compare(
    manifest: Manifest,
    sizes: Mapping[str, int],
    digest: Callable[[str], str],
    unsupported: Mapping[str, str],
) -> list[Problem]:
    """Check the files found in a bundle against its manifest.

    `sizes` holds the size of every file found and `digest` returns a file's SHA-256.
    A file is only hashed when its size matches, so a large file that changed size is
    reported without being read.
    """
    problems = []
    for entry in manifest.files:
        size = sizes.get(entry.path)
        if size is None:
            problems.append(
                Problem(Kind.MISSING, "Listed in the manifest but not found.", entry.path)
            )
        elif size != entry.size:
            message = f"Size is {size:,} bytes; the manifest says {entry.size:,}."
            problems.append(Problem(Kind.CHANGED, message, entry.path))
        elif digest(entry.path) != entry.sha256:
            problems.append(
                Problem(Kind.CHANGED, "SHA-256 doesn't match the manifest.", entry.path)
            )

    listed = {entry.path for entry in manifest.files}
    for path in sorted(sizes.keys() - listed):
        problems.append(Problem(Kind.EXTRA, "Not listed in the manifest.", path))
    for path, reason in sorted(unsupported.items()):
        problems.append(Problem(Kind.UNSUPPORTED, f"Can't be in a bundle because {reason}.", path))
    return problems


def normalize_digest(value: str) -> str:
    """Accept a hex digest in either case, with or without a "sha256:" prefix."""
    return value.strip().lower().removeprefix("sha256:")
