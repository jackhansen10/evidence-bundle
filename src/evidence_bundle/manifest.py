"""The manifest at the root of every bundle, and the rules for the paths it lists.

docs/format.md describes the format for anyone reading or writing it without this tool.
"""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import PureWindowsPath
from typing import Any

FORMAT = "evidence-bundle/1"
MANIFEST_NAME = "manifest.json"

_SHA256 = re.compile(r"[0-9a-f]{64}")
# Current KSI IDs look like KSI-IAM-APM and families like KSI-IAM. Earlier FedRAMP
# releases numbered them (KSI-IAM-01), so the shape is kept loose.
_KSI = re.compile(r"KSI-[A-Z0-9]+(?:-[A-Z0-9]+)*")
_TIME_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


class ManifestError(ValueError):
    """The manifest can't be parsed or doesn't follow the format."""


@dataclass(frozen=True)
class FileEntry:
    path: str
    size: int
    sha256: str


@dataclass(frozen=True)
class Manifest:
    id: str
    created: datetime
    files: tuple[FileEntry, ...]
    collector: str | None = None
    description: str | None = None
    ksis: tuple[str, ...] = ()
    controls: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    generator: str | None = None

    @property
    def total_size(self) -> int:
        return sum(entry.size for entry in self.files)

    def to_bytes(self) -> bytes:
        """Serialize the manifest. The same manifest always gives the same bytes."""
        doc: dict[str, Any] = {
            "format": FORMAT,
            "id": self.id,
            "created": format_time(self.created),
        }
        optional: dict[str, Any] = {
            "collector": self.collector,
            "description": self.description,
            "ksis": list(self.ksis),
            "controls": list(self.controls),
            "exclude": list(self.exclude),
            "generator": self.generator,
        }
        doc.update((key, value) for key, value in optional.items() if value)
        doc["files"] = [
            {"path": entry.path, "size": entry.size, "sha256": entry.sha256} for entry in self.files
        ]
        return (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode()

    @classmethod
    def from_bytes(cls, data: bytes) -> Manifest:
        try:
            doc = json.loads(data.decode())
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ManifestError(f"not valid JSON: {exc}") from None
        if not isinstance(doc, dict):
            raise ManifestError("not a JSON object")
        if "format" not in doc:
            raise ManifestError('it has no "format"')
        if doc["format"] != FORMAT:
            raise ManifestError(f'unsupported format {doc["format"]!r}; expected "{FORMAT}"')

        files = _list(doc, "files", required=True)
        entries = tuple(_file_entry(index, item) for index, item in enumerate(files))
        seen: set[str] = set()
        for entry in entries:
            if entry.path in seen:
                raise ManifestError(f'"{entry.path}" is listed more than once')
            seen.add(entry.path)

        ksis = tuple(_strings(doc, "ksis"))
        for ksi in ksis:
            if not is_ksi_id(ksi):
                raise ManifestError(f'"{ksi}" is not a KSI ID, such as KSI-IAM-APM')

        return cls(
            id=_uuid(doc.get("id")),
            created=_timestamp(doc.get("created")),
            files=entries,
            collector=_optional_string(doc, "collector"),
            description=_optional_string(doc, "description"),
            ksis=ksis,
            controls=tuple(_strings(doc, "controls")),
            exclude=tuple(_strings(doc, "exclude")),
            generator=_optional_string(doc, "generator"),
        )


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def is_sha256(value: str) -> bool:
    return _SHA256.fullmatch(value) is not None


def is_ksi_id(value: str) -> bool:
    return _KSI.fullmatch(value) is not None


def format_time(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime(_TIME_FORMAT)


def path_problem(path: str) -> str | None:
    """Say why `path` can't name a file in a bundle, or return None if it can.

    Paths are relative, use forward slashes, and must stay inside the bundle on every
    platform, so anything Windows would read as a drive or root is refused too.
    """
    if not path:
        return "the path is empty"
    if any(ord(char) < 32 or ord(char) == 127 for char in path):
        return "the path contains a control character"
    if "\\" in path:
        return "the path contains a backslash"
    if path.startswith("/") or PureWindowsPath(path).anchor:
        return "the path is absolute"
    if any(part in ("", ".", "..") for part in path.split("/")):
        return 'the path has an empty, "." or ".." segment'
    return None


def _file_entry(index: int, item: object) -> FileEntry:
    where = f"files[{index}]"
    if not isinstance(item, dict):
        raise ManifestError(f"{where} is not an object")
    path, size, digest = item.get("path"), item.get("size"), item.get("sha256")
    if not isinstance(path, str):
        raise ManifestError(f"{where}.path is not a string")
    problem = "the manifest can't list itself" if path == MANIFEST_NAME else path_problem(path)
    if problem:
        raise ManifestError(f'{where}.path "{path}" is not allowed: {problem}')
    # bool is a subclass of int, and true is not a size.
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise ManifestError(f"{where}.size is not a whole number of bytes")
    if not isinstance(digest, str) or not is_sha256(digest):
        raise ManifestError(f"{where}.sha256 is not 64 lower-case hex digits")
    return FileEntry(path, size, digest)


def _list(doc: dict[str, Any], key: str, *, required: bool = False) -> list[object]:
    value = doc.get(key)
    if value is None and not required:
        return []
    if not isinstance(value, list):
        raise ManifestError(f'"{key}" is not a list')
    return value


def _strings(doc: dict[str, Any], key: str) -> list[str]:
    values = _list(doc, key)
    strings = [value for value in values if isinstance(value, str) and value]
    if len(strings) != len(values):
        raise ManifestError(f'"{key}" must contain only non-empty strings')
    return strings


def _optional_string(doc: dict[str, Any], key: str) -> str | None:
    value = doc.get(key)
    if value is not None and not isinstance(value, str):
        raise ManifestError(f'"{key}" is not a string')
    return value


def _uuid(value: object) -> str:
    if isinstance(value, str):
        try:
            return str(uuid.UUID(value))
        except ValueError:
            pass
    raise ManifestError(f'"id" {value!r} is not a UUID')


def _timestamp(value: object) -> datetime:
    if isinstance(value, str):
        try:
            moment = datetime.fromisoformat(value)
        except ValueError:
            pass
        else:
            if moment.tzinfo is not None:
                return moment.astimezone(UTC)
    raise ManifestError(
        f'"created" {value!r} is not a timestamp with a time zone, like 2026-12-01T09:30:00Z'
    )
