# Bundle format, version 1

This describes what evidence-bundle writes and checks, for anyone who wants to produce
or verify bundles with their own tools.

## Layout

A bundle is a directory of files with `manifest.json` at its top. Any file in the
directory, at any depth, belongs to the bundle unless its path matches one of the
manifest's `exclude` patterns. Empty directories aren't recorded.

## The manifest

`manifest.json` is a UTF-8 JSON object:

```json
{
  "format": "evidence-bundle/1",
  "id": "0885f0e1-46b6-4d4e-a3cf-45c4aaede927",
  "created": "2026-12-01T15:04:00Z",
  "collector": "Example Corp compliance pipeline",
  "description": "Quarterly access review of the production AWS account",
  "ksis": ["KSI-IAM-ELP"],
  "controls": ["AC-2", "AC-6"],
  "generator": "evidence-bundle 0.1.0",
  "files": [
    {
      "path": "access-review.csv",
      "size": 365,
      "sha256": "9209c9223334d83fe99fca8e489d4765b2cdd057a4c77ce07fbfb1597cbc7d1c"
    }
  ]
}
```

| Field | Required | Meaning |
| --- | --- | --- |
| `format` | yes | Always `evidence-bundle/1` for this version. |
| `id` | yes | A UUID, generated when the bundle is sealed. |
| `created` | yes | When the bundle was sealed, as an RFC 3339 timestamp. evidence-bundle writes UTC with a `Z`. |
| `collector` | no | Who or what collected the evidence. |
| `description` | no | What the evidence is. |
| `ksis` | no | FedRAMP 20x Key Security Indicator IDs the evidence supports. |
| `controls` | no | Control IDs the evidence supports, in whatever catalog you use. |
| `exclude` | no | Patterns for files that aren't part of the bundle (see below). |
| `generator` | no | The tool and version that wrote the manifest. |
| `files` | yes | One entry per file. |

Each entry in `files` has:

| Field | Meaning |
| --- | --- |
| `path` | The file's path from the top of the bundle. |
| `size` | Its length in bytes. |
| `sha256` | The SHA-256 of its contents, as 64 lower-case hex digits. |

Readers should ignore fields they don't know. Optional fields that would be empty are
left out.

## Paths

Paths use `/` as the separator and are case-sensitive. A path is rejected if it:

- is empty or starts with `/`;
- has an empty, `.` or `..` segment;
- contains a backslash or a control character;
- would be read on Windows as having a drive or root, such as `C:x`;
- is `manifest.json` itself.

Together these keep every listed file inside the bundle on every platform. A manifest
must not list the same path twice.

evidence-bundle won't seal two paths that differ only in case or Unicode normalization,
or a file that would be confused with `manifest.json` that way, because macOS treats
such names as the same file by default, and Windows does for case. Readers don't have
to reject a manifest that lists them.

## The manifest digest

The manifest digest is the SHA-256 of the exact bytes of `manifest.json`. It is the
bundle's identity: it doesn't depend on how the bundle is copied or archived, and since
the manifest holds the hash of every file, a digest that matches covers them all.

evidence-bundle writes the manifest the same way every time, with the keys in the order
above, files sorted by path, two-space indentation, non-ASCII characters left as UTF-8,
and a final newline. Nothing depends on that, though. The digest is taken over the
bytes as they are, so a reformatted manifest is a different manifest.

## Verification

A bundle verifies when its manifest is valid and:

- every listed file exists, is a regular file, and has the listed size and SHA-256;
- there is no other file, apart from those matching an `exclude` pattern;
- nothing in it is a symbolic link, hard link, device or other special file;
- if a digest was expected, the manifest digest matches it.

## Exclude patterns

Patterns use shell-style wildcards (`*`, `?`, `[seq]`), matched case-sensitively. A
pattern without a `/` is matched against each file's and directory's own name. A
pattern with a `/` is matched against the whole path, and its `*` can match across `/`.
A directory that matches is excluded with everything in it.

## Archives

A bundle can be stored as a tar archive, compressed or not, or as a zip archive. The
manifest is at the top of the archive or inside a single top-level directory, and the
bundle is everything alongside it. Entries for directories are allowed; links and
other special entries are not. Names are read with any leading `./` removed, and must
not appear twice. In a zip, a backslash in a name is read as `/`, and the AppleDouble
files (`._` names) that Finder adds under a top-level `__MACOSX` directory are ignored.

`evidence-bundle pack` writes the manifest first, then the files in manifest order, in
PAX format, with mode 0644, owner and group 0 with no names, and every timestamp set to
`created`. The gzip header carries no file name or time.
