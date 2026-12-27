"""Describing a bundle in the formats that cite evidence: OSCAL and FedRAMP 20x."""

from __future__ import annotations

import mimetypes
import uuid
from typing import Any
from urllib.parse import quote

from .manifest import MANIFEST_NAME, Manifest

# Python's built-in table only. The module-level functions also read the system's
# tables (and the registry on Windows), which would make the output differ by machine.
_MEDIA_TYPES = mimetypes.MimeTypes()

# mimetypes reads report.csv.gz as text/csv with a gzip encoding. OSCAL has no field
# for the encoding, and a reader told the file is CSV would get gzip, so a compressed
# file is labeled by its compression. Brotli has no registered media type, so a .br
# file gets none.
_COMPRESSED_MEDIA_TYPES = {
    "gzip": "application/gzip",
    "bzip2": "application/x-bzip2",
    "xz": "application/x-xz",
    "compress": "application/x-compress",
}

# The values FedRAMP's Security Decision Record schema allows for evidenceType.
FEDRAMP_EVIDENCE_TYPES = (
    "Log",
    "Report",
    "Screenshot",
    "Configuration",
    "Policy",
    "Procedure",
    "Audit Record",
)


def oscal_back_matter(
    manifest: Manifest, manifest_sha256: str, *, href_base: str | None = None
) -> dict[str, Any]:
    """An OSCAL back-matter object with a resource for the manifest and one per file.

    Each resource links to its file with its SHA-256, so assessment results can cite
    the evidence by hash. Resource UUIDs are derived from the bundle ID and the path,
    which keeps them the same each time the bundle is exported.
    """
    namespace = uuid.UUID(manifest.id)

    def resource(path: str, sha256: str, **details: str) -> dict[str, Any]:
        rlink: dict[str, Any] = {"href": _href(path, href_base)}
        media_type = _media_type(path)
        if media_type:
            rlink["media-type"] = media_type
        rlink["hashes"] = [{"algorithm": "SHA-256", "value": sha256}]
        return {"uuid": str(uuid.uuid5(namespace, path)), **details, "rlinks": [rlink]}

    resources = [
        resource(
            MANIFEST_NAME,
            manifest_sha256,
            title="Evidence bundle manifest",
            description=_summary(manifest, manifest_sha256),
        )
    ]
    resources += [resource(entry.path, entry.sha256, title=entry.path) for entry in manifest.files]
    return {"back-matter": {"resources": resources}}


def fedramp_evidence(
    manifest: Manifest,
    manifest_sha256: str,
    *,
    location: str,
    evidence_type: str | None = None,
) -> dict[str, str]:
    """A ksiEvidence entry for a FedRAMP 20x Security Decision Record.

    The description carries the manifest's SHA-256, so the published record pins the
    exact bundle: anyone can download it from `location` and check it with
    `evidence-bundle verify --expect`.
    """
    evidence = {}
    if evidence_type:
        evidence["evidenceType"] = evidence_type
    summary = _summary(manifest, manifest_sha256)
    if manifest.description:
        description = manifest.description.strip()
        punctuation = "" if description.endswith((".", "!", "?")) else "."
        summary = f"{description}{punctuation} {summary}"
    evidence["evidenceDescription"] = summary
    evidence["evidenceLocation"] = location
    evidence["lastUpdated"] = manifest.created.date().isoformat()
    return evidence


def _summary(manifest: Manifest, manifest_sha256: str) -> str:
    count = len(manifest.files)
    files = "1 file" if count == 1 else f"{count} files"
    sealed = manifest.created.strftime("%Y-%m-%d %H:%M UTC")
    return f"Evidence bundle of {files}, sealed {sealed}. Manifest SHA-256: {manifest_sha256}."


def _media_type(path: str) -> str | None:
    media_type, encoding = _MEDIA_TYPES.guess_type(path)
    if encoding:
        return _COMPRESSED_MEDIA_TYPES.get(encoding)
    return media_type


def _href(path: str, base: str | None) -> str:
    relative = quote(path, safe="/")
    return f"{base.rstrip('/')}/{relative}" if base else relative
