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
