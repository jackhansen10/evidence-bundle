# Security

Please report vulnerabilities privately through
[GitHub's vulnerability reporting](https://github.com/jackhansen10/evidence-bundle/security/advisories/new),
not in a public issue. Include the version, the command you ran and, if one triggers
the problem, a bundle or archive with nothing real in it.

Fixes go into the latest version on `main`.

The point of this tool is to tell you whether a bundle changed, so the most serious
bug is one that makes a changed, incomplete or padded bundle verify. Crafted manifests
or archives that crash or hang it, or make it read or write outside the bundle, are in
scope too.
