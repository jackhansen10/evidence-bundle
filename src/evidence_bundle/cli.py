from __future__ import annotations

import argparse
import io
import json
import sys
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import TextIO
from urllib.parse import urlsplit

from . import __version__
from .archive import Source, pack, read_archive_manifest, verify_archive
from .directory import read_manifest, seal, verify_directory
from .export import FEDRAMP_EVIDENCE_TYPES, fedramp_evidence, oscal_back_matter
from .manifest import Manifest, ManifestError, format_time, is_ksi_id, is_sha256, sha256
from .model import BundleError, Result, normalize_digest

EXIT_OK, EXIT_FAILED, EXIT_ERROR = 0, 1, 2

# A BUNDLE of "-" is an archive read from standard input.
_STDIN = "-"

Command = Callable[[argparse.Namespace], int]


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    command: Command = args.command
    try:
        return command(args)
    except (BundleError, ManifestError, OSError) as exc:
        print(f"evidence-bundle: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


def _seal(args: argparse.Namespace) -> int:
    manifest, data = seal(
        args.directory,
        collector=args.collector,
        description=args.description,
        ksis=args.ksi,
        controls=args.control,
        exclude=args.exclude,
        overwrite=args.overwrite,
    )
    print(f"Sealed {_files(manifest)} in {args.directory}.")
    print(f"Manifest SHA-256: {sha256(data)}")
    return EXIT_OK


def _verify(args: argparse.Namespace) -> int:
    result = _verify_bundle(args.bundle, args.expect)
    if args.format == "json":
        print(json.dumps(_result_json(args.bundle, result), indent=2))
    elif result.ok:
        assert result.manifest is not None
        print(f"Verified {_files(result.manifest)} in {_display(args.bundle)}.")
        print(f"Manifest SHA-256: {result.manifest_sha256}")
    else:
        _print_failure(args.bundle, result)
    return EXIT_OK if result.ok else EXIT_FAILED


def _pack(args: argparse.Namespace) -> int:
    result = pack(args.directory, args.output, overwrite=args.overwrite)
    if not result.ok:
        _print_failure(args.directory, result, file=sys.stderr)
        return EXIT_FAILED
    assert result.manifest is not None
    print(f"Packed {_files(result.manifest)} from {args.directory} into {args.output}.")
    print(f"Manifest SHA-256: {result.manifest_sha256}")
    return EXIT_OK


def _show(args: argparse.Namespace) -> int:
    source = _source(args.bundle)
    if isinstance(source, Path) and source.is_dir():
        data = read_manifest(source)
    else:
        data = read_archive_manifest(source)
    manifest = Manifest.from_bytes(data)
    details = [
        ("Bundle ID", manifest.id),
        ("Sealed", format_time(manifest.created)),
        ("Collector", manifest.collector),
        ("Description", manifest.description),
        ("KSIs", ", ".join(manifest.ksis)),
        ("Controls", ", ".join(manifest.controls)),
        ("Excluded", ", ".join(manifest.exclude)),
        ("Files", f"{len(manifest.files)} ({_human_size(manifest.total_size)})"),
        ("Manifest SHA-256", sha256(data)),
    ]
    for label, value in details:
        if value:
            print(f"{label + ':':<18}{value}")
    print()
    for entry in manifest.files:
        print(f"{_human_size(entry.size):>10}  {entry.path}")
    return EXIT_OK


def _export(args: argparse.Namespace) -> int:
    result = _verify_bundle(args.bundle, args.expect)
    if not result.ok:
        _print_failure(args.bundle, result, file=sys.stderr)
        return EXIT_FAILED
    assert result.manifest is not None
    assert result.manifest_sha256 is not None

    if args.format == "oscal":
        document: object = oscal_back_matter(
            result.manifest, result.manifest_sha256, href_base=args.href_base
        )
    else:
        if not args.location:
            raise BundleError(
                "--format fedramp needs --location, the URI the bundle is published at."
            )
        document = fedramp_evidence(
            result.manifest,
            result.manifest_sha256,
            location=args.location,
            evidence_type=args.evidence_type,
        )
    print(json.dumps(document, indent=2, ensure_ascii=False))
    return EXIT_OK


def _verify_bundle(bundle: str, expect: str | None) -> Result:
    source = _source(bundle)
    if isinstance(source, Path) and source.is_dir():
        return verify_directory(source, expect=expect)
    return verify_archive(source, expect=expect)


def _source(bundle: str) -> Source:
    if bundle != _STDIN:
        return Path(bundle)
    stream = sys.stdin.buffer
    if not isinstance(stream, io.BufferedReader):
        raise BundleError("Standard input can't be read as bytes.")
    return stream


def _display(bundle: str) -> str:
    return "standard input" if bundle == _STDIN else bundle


def _print_failure(bundle: str, result: Result, *, file: TextIO | None = None) -> None:
    out = file or sys.stdout
    for problem in result.problems:
        where = f"{problem.path}: " if problem.path else ""
        print(f"{problem.kind:<12}{where}{problem.message}", file=out)
    count = len(result.problems)
    print(
        f"{_display(bundle)} failed verification: {count} problem{'' if count == 1 else 's'}.",
        file=out,
    )


def _result_json(bundle: str, result: Result) -> dict[str, object]:
    manifest = result.manifest
    return {
        "bundle": bundle,
        "verified": result.ok,
        "bundleId": manifest.id if manifest else None,
        "manifestSha256": result.manifest_sha256,
        "files": len(manifest.files) if manifest else None,
        "problems": [
            {"kind": str(problem.kind), "path": problem.path, "message": problem.message}
            for problem in result.problems
        ],
    }


def _files(manifest: Manifest) -> str:
    count = len(manifest.files)
    return f"{count} file{'' if count == 1 else 's'} ({_human_size(manifest.total_size)})"


def _human_size(size: int) -> str:
    if size < 1000:
        return f"{size} byte{'' if size == 1 else 's'}"
    value = float(size)
    for unit in ("kB", "MB", "GB"):
        value /= 1000
        if round(value, 1) < 1000:
            return f"{value:.1f} {unit}"
    return f"{value / 1000:.1f} TB"


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="evidence-bundle",
        description="Seal compliance evidence with SHA-256 hashes and verify it hasn't changed.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    commands = parser.add_subparsers(title="commands", required=True, metavar="COMMAND")

    seal_parser = commands.add_parser(
        "seal",
        help="hash every file in a directory and write its manifest",
        description="Hash every file under DIRECTORY and write DIRECTORY/manifest.json.",
    )
    seal_parser.set_defaults(command=_seal)
    seal_parser.add_argument("directory", type=_directory, metavar="DIRECTORY")
    seal_parser.add_argument(
        "--collector", metavar="NAME", help="who or what collected the evidence"
    )
    seal_parser.add_argument(
        "--description", metavar="TEXT", help="what the evidence is, in a sentence"
    )
    seal_parser.add_argument(
        "--ksi",
        action="append",
        default=[],
        type=_ksi_id,
        metavar="ID",
        help="a FedRAMP 20x KSI the evidence supports, such as KSI-IAM-APM (repeatable)",
    )
    seal_parser.add_argument(
        "--control",
        action="append",
        default=[],
        type=_non_empty,
        metavar="ID",
        help="a control the evidence supports, such as AC-2 (repeatable)",
    )
    seal_parser.add_argument(
        "--exclude",
        action="append",
        default=[],
        type=_non_empty,
        metavar="PATTERN",
        help=(
            "leave out files and directories whose name matches PATTERN, or whose path "
            "does if PATTERN has a slash (repeatable). Verification ignores them too."
        ),
    )
    seal_parser.add_argument(
        "--overwrite", action="store_true", help="replace an existing manifest"
    )

    verify_parser = commands.add_parser(
        "verify",
        help="check a bundle against its manifest",
        description=(
            "Check that every file in the manifest is present and unchanged, and that "
            "nothing was added. BUNDLE is a sealed directory or a tar or zip archive of one, "
            "or - to read a tar archive from standard input."
        ),
    )
    verify_parser.set_defaults(command=_verify)
    verify_parser.add_argument("bundle", type=_bundle, metavar="BUNDLE")
    verify_parser.add_argument(
        "--expect",
        type=_digest,
        metavar="SHA256",
        help="the manifest SHA-256 you recorded when the bundle was sealed",
    )
    verify_parser.add_argument(
        "--format", choices=("text", "json"), default="text", help="output format (default: text)"
    )

    pack_parser = commands.add_parser(
        "pack",
        help="verify a sealed directory and write it to a .tar.gz",
        description=(
            "Verify DIRECTORY and write it to a .tar.gz that holds the manifest and the files "
            "it lists. Packing the same bundle again gives the same archive."
        ),
    )
    pack_parser.set_defaults(command=_pack)
    pack_parser.add_argument("directory", type=_directory, metavar="DIRECTORY")
    pack_parser.add_argument(
        "-o", "--output", type=Path, required=True, metavar="ARCHIVE", help="the .tar.gz to write"
    )
    pack_parser.add_argument(
        "--overwrite", action="store_true", help="replace ARCHIVE if it exists"
    )

    show_parser = commands.add_parser(
        "show",
        help="print what a bundle's manifest says",
        description="Print a bundle's manifest. This doesn't check the files; verify does.",
    )
    show_parser.set_defaults(command=_show)
    show_parser.add_argument("bundle", type=_bundle, metavar="BUNDLE")

    export_parser = commands.add_parser(
        "export",
        help="describe a verified bundle as OSCAL or FedRAMP 20x evidence",
        description=(
            "Verify BUNDLE, then print it as an OSCAL back-matter object or as a ksiEvidence "
            "entry for a FedRAMP 20x Security Decision Record."
        ),
    )
    export_parser.set_defaults(command=_export)
    export_parser.add_argument("bundle", type=_bundle, metavar="BUNDLE")
    export_parser.add_argument("--format", choices=("oscal", "fedramp"), required=True)
    export_parser.add_argument(
        "--expect",
        type=_digest,
        metavar="SHA256",
        help="refuse to export unless the manifest SHA-256 is this one",
    )
    export_parser.add_argument(
        "--location",
        type=_uri,
        metavar="URI",
        help="fedramp: where the bundle is published, such as https://example.com/bundle.tar.gz",
    )
    export_parser.add_argument(
        "--evidence-type",
        choices=FEDRAMP_EVIDENCE_TYPES,
        metavar="TYPE",
        help=f"fedramp: the evidenceType, one of {', '.join(FEDRAMP_EVIDENCE_TYPES)}",
    )
    export_parser.add_argument(
        "--href-base",
        metavar="URI",
        help="oscal: prefix for each file's link (default: links relative to the bundle)",
    )
    return parser


def _bundle(value: str) -> str:
    if value != _STDIN and not Path(value).exists():
        raise argparse.ArgumentTypeError(f"no such file or directory: {value}")
    return value


def _directory(value: str) -> Path:
    path = Path(value)
    if not path.is_dir():
        raise argparse.ArgumentTypeError(f"not a directory: {value}")
    return path


def _ksi_id(value: str) -> str:
    if not is_ksi_id(value):
        raise argparse.ArgumentTypeError(f"{value!r} is not a KSI ID, such as KSI-IAM-APM")
    return value


def _digest(value: str) -> str:
    # Caught here so a mistyped digest exits 2, not 1: a CI job should be able to tell
    # "the bundle changed" from "the check was never run".
    digest = normalize_digest(value)
    if not is_sha256(digest):
        raise argparse.ArgumentTypeError(f"{value!r} is not a SHA-256 digest of 64 hex digits")
    return digest


def _non_empty(value: str) -> str:
    if not value.strip():
        raise argparse.ArgumentTypeError("can't be empty")
    return value


def _uri(value: str) -> str:
    if not urlsplit(value).scheme:
        raise argparse.ArgumentTypeError(
            f"{value!r} is not a full URI, such as https://example.com/x"
        )
    return value
