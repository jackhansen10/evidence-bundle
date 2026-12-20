# Contributing

Bug reports are most useful with the command you ran, its output, and the manifest if
you can share it. For a bundle that verifies when it shouldn't, or fails when it
should pass, a small archive that reproduces it is even better.

The tool is deliberately small. It has no dependencies, and the manifest format in
[docs/format.md](docs/format.md) only changes in ways that keep existing bundles
verifiable. A change to the format needs a new `format` version and support for
reading the old one.

## Development

```console
$ uv sync
$ uv run pytest
$ uv run ruff check && uv run ruff format --check && uv run mypy
```

CI runs the same commands on Linux with Python 3.11 to 3.13 and on macOS and Windows,
along with CodeQL and a gitleaks scan of the full history. Changes reach `main` through
a pull request once those checks pass.

A few things to keep in mind:

- Read every file as bytes. Anything that changes line endings or encodings changes
  hashes.
- Paths in a bundle always use `/`. Convert at the edge, when touching the filesystem.
- Nothing from a manifest or an archive is trusted until it has been checked. Paths go
  through `path_problem` before they are joined to anything.
- Messages are for the person looking at the bundle: say what is wrong with which file.

## Releasing

Pushing a tag such as `v0.2.0` runs the release workflow. It checks that the tagged
commit is on `main`, builds the sdist and wheel, installs the wheel in a clean
environment, checks that its version matches the tag and that it verifies the example
bundle, then publishes to PyPI and creates a GitHub release with the same files.

1. Bump `__version__` in `src/evidence_bundle/__init__.py` in a pull request.
2. Once it's merged, tag the merge commit and push the tag:

   ```console
   $ git tag -s v0.2.0 -m v0.2.0
   $ git push origin v0.2.0
   ```

PyPI accepts the upload through
[trusted publishing](https://docs.pypi.org/trusted-publishers/), so the repository
holds no PyPI token. Before the first release, add a pending publisher on PyPI for
project `evidence-bundle`, repository `jackhansen10/evidence-bundle`, workflow
`release.yml` and environment `pypi`, and create the `pypi` environment under the
repository's settings with yourself as a required reviewer, so a pushed tag waits for
approval before anything is published. The first release is `v0.1.0`, the version
already in the package, so it needs no bump.
