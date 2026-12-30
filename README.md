# evidence-bundle

Seal a folder of compliance evidence with SHA-256 hashes, then check later that nothing
in it changed, went missing or was added.

Audit evidence is collected once and read many times: by the team that gathered it, by
the assessor, and by whoever asks next year how a control was tested. By then it has
been copied between shared drives and ticket attachments, and nobody can say for sure
that the export in front of them is the one that was collected. evidence-bundle writes
a manifest listing every file with its size and SHA-256, and gives you a single hash
for the whole bundle. Record that hash somewhere the evidence can't change it, and
anyone can confirm the bundle is intact with one command, or with `sha256sum` if they'd
rather not install anything.

It has no dependencies beyond Python, and works on a directory or on a tar or zip
archive of one.

## Quick start

Requires Python 3.11 or newer. Install it from PyPI:

```console
$ pipx install evidence-bundle
```

Seal a directory once the evidence is in it:

```console
$ evidence-bundle seal access-review-2026-11 \
    --description "Quarterly access review of the production AWS account" \
    --ksi KSI-IAM-ELP --control AC-2 --control AC-6
Sealed 3 files (1.1 kB) in access-review-2026-11.
Manifest SHA-256: 03d10b678f13dca8b5c5a80e86ae2d12ce46c788d536b6657540f83b10e46715
```

Keep that hash with whatever cites the evidence: the audit request, the ticket, or the
Security Decision Record. To check the bundle later:

```console
$ evidence-bundle verify access-review-2026-11 \
    --expect 03d10b678f13dca8b5c5a80e86ae2d12ce46c788d536b6657540f83b10e46715
Verified 3 files (1.1 kB) in access-review-2026-11.
Manifest SHA-256: 03d10b678f13dca8b5c5a80e86ae2d12ce46c788d536b6657540f83b10e46715
```

If anything is different, you get one line per problem:

```console
$ evidence-bundle verify access-review-2026-11
changed     access-review.csv: SHA-256 doesn't match the manifest.
missing     reviewer-notes.md: Listed in the manifest but not found.
extra       aws/credential-report-v2.csv: Not listed in the manifest.
access-review-2026-11 failed verification: 3 problems.
```

The exit code is 0 when the bundle verifies, 1 when it doesn't, and 2 when the command
couldn't run, such as when the directory is already sealed or `--expect` isn't a
SHA-256 digest. `--format json` gives the result as JSON.

[`examples/access-review-2026-11`](examples/access-review-2026-11) is a sealed bundle
you can try the commands on.

## Commands

| Command | What it does |
| --- | --- |
| `seal DIRECTORY` | Hashes every file under the directory and writes `manifest.json` at its top. |
| `verify BUNDLE` | Checks a sealed directory or archive against its manifest. |
| `pack DIRECTORY -o FILE.tar.gz` | Verifies a sealed directory and writes it to a reproducible archive. |
| `show BUNDLE` | Prints what the manifest says, without checking the files. |
| `export BUNDLE --format oscal\|fedramp` | Verifies the bundle and prints it as OSCAL or FedRAMP 20x evidence. |

`evidence-bundle COMMAND --help` lists each command's options. The ones on `seal`:

```text
--collector NAME     who or what collected the evidence
--description TEXT   what the evidence is, in a sentence
--ksi ID             a FedRAMP 20x KSI the evidence supports (repeatable)
--control ID         a control the evidence supports, such as AC-2 (repeatable)
--exclude PATTERN    leave out matching files and directories (repeatable)
--overwrite          replace an existing manifest
```

`--exclude` patterns are shell-style. A pattern without a slash matches a name at any
depth, so `.DS_Store` skips every one; a pattern with a slash, such as `logs/*.tmp`,
matches the path from the top of the bundle. The patterns are saved in the manifest,
and `verify` ignores matching files too, so a `.DS_Store` that Finder adds later
doesn't fail the bundle.

Symbolic links are refused rather than followed, since what a link points to can
change without the bundle changing. Copy the file in instead.

`seal` also refuses names that differ only in case, such as `Report.csv` and
`report.csv`. Linux keeps them apart, but macOS and Windows treat them as one file, so
the bundle would fail verification as soon as someone copied it there.

## What a passing check tells you

The manifest lists the SHA-256 of every file, so the SHA-256 of the manifest, the
manifest digest, covers the whole bundle. Change one byte of one file and the file no
longer matches its entry; edit the entry to match and the digest changes.

On its own, `verify` catches accidents: an export overwritten by a newer one, a
screenshot lost in a copy, a draft dropped into the folder. It can't catch someone who
edits a file and seals the bundle again, because the new manifest is consistent too.
That's what the recorded digest is for. As long as it's kept outside the bundle,
`verify --expect` proves the bundle is the one you recorded.

The digest says the bundle hasn't changed, not who made it. If you need that, sign
`manifest.json` with a tool built for the job, such as `ssh-keygen -Y sign` or
Sigstore's `cosign sign-blob`, and keep the signature next to the bundle. And nothing
here can tell you whether the evidence is any good: a bundle of the wrong exports
verifies just as well as the right ones.

## Archives

`pack` writes a `.tar.gz` holding the manifest and the files it lists, inside a
directory named after the bundle. Owners, permissions and times are fixed, with every
file dated to when the bundle was sealed, so packing the same bundle twice gives the
same archive. The manifest digest is still the bundle's identity: it stays the same if
the bundle is repacked or compressed differently, and the archive's hash doesn't.

`verify`, `show` and `export` read archives directly, without extracting anything.
An archive you made yourself with `tar -czf bundle.tar.gz bundle/` works too, as do
`.tar`, `.tar.bz2` and `.tar.xz`, and a `.zip` of the bundle's folder, such as one
from Finder's Compress or a shared drive's folder download. Links, duplicate entries
and paths that would land outside the bundle when extracted are all reported as
problems. A password-protected zip has to be unzipped first.

Pass `-` as the bundle to read a tar archive from standard input, which checks a
published bundle without saving it first:

```console
$ curl -fsSL https://trust.example.com/evidence/access-review-2026-11.tar.gz \
    | evidence-bundle verify - \
      --expect 03d10b678f13dca8b5c5a80e86ae2d12ce46c788d536b6657540f83b10e46715
```

A zip can't be read that way, since the list of its entries is at the end. Save it to
a file, or redirect it with `< bundle.zip`.

## Checking a bundle without this tool

The manifest is plain JSON, so a sealed directory can be checked with standard tools:

```console
$ cd access-review-2026-11
$ sha256sum manifest.json
$ jq -r '.files[] | "\(.sha256)  \(.path)"' manifest.json | sha256sum --check
```

The first line prints the manifest digest to compare with the recorded one, and the
second checks every file in the manifest. Unlike `verify`, it won't notice files that
were added. On macOS, use `shasum -a 256` for `sha256sum`.

[docs/format.md](docs/format.md) describes the manifest for anyone writing their own
tooling around it.

## FedRAMP 20x and OSCAL

`export --format fedramp` prints a `ksiEvidence` entry for a FedRAMP 20x Security
Decision Record, with the manifest digest in its description. Publish the bundle,
point `--location` at it, and the record you publish pins the exact evidence behind
each KSI:

```console
$ evidence-bundle export access-review-2026-11.tar.gz --format fedramp \
    --location https://trust.example.com/evidence/access-review-2026-11.tar.gz \
    --evidence-type Report
{
  "evidenceType": "Report",
  "evidenceDescription": "Quarterly access review of the production AWS account. Evidence bundle of 3 files, sealed 2026-12-01 15:04 UTC. Manifest SHA-256: 03d10b678f13dca8b5c5a80e86ae2d12ce46c788d536b6657540f83b10e46715.",
  "evidenceLocation": "https://trust.example.com/evidence/access-review-2026-11.tar.gz",
  "lastUpdated": "2026-12-01"
}
```

`export` takes `--expect` too. Give it the digest you recorded at sealing and it
refuses a bundle that was sealed again since, rather than putting the new digest in the
record without anyone noticing.

[fedramp-lint](https://github.com/jackhansen10/fedramp-lint) checks the record once the
entry is in it.

`export --format oscal` prints an OSCAL `back-matter` object with one resource for the
manifest and one for each file, each linking to the file with its SHA-256. Add the
resources to an assessment results document and cite them from an observation's
`relevant-evidence` as `#` followed by the resource's UUID. The UUIDs are derived from
the bundle ID and the file's path, so exporting again gives the same ones. Links are
relative to the bundle unless you pass `--href-base`.

## In CI

If your evidence lives in a repository, check it on every pull request:

```yaml
- run: pipx install evidence-bundle==0.1.0
- run: |
    status=0
    for bundle in evidence/*/; do
      evidence-bundle verify "$bundle" || status=1
    done
    exit "$status"
```

Pin the version so the check only changes when you change it. GitHub Actions runs steps
with `bash -e`, which would stop the loop at the first bundle that fails; collecting
the exit status reports every broken bundle in one run.

Bundles that are checked into git should be marked binary in `.gitattributes`
(`evidence/** -text`), or line-ending conversion on Windows checkouts will change their
hashes.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) covers the development setup.

## License

[Apache-2.0](LICENSE).
