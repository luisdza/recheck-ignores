# Security policy

## Supported versions

The latest release receives security fixes. Each release is a version tag, such as `v1.2.0`,
that never moves, so update to the latest release when a security fix is published. Dependabot's
`github-actions` updates propose each new release as a pull request.

## Reporting a vulnerability

Use [GitHub private vulnerability reporting](https://github.com/luisdza/recheck-ignores/security/advisories/new)
to report security problems in recheck-ignores. Include the affected version, steps to reproduce,
expected and observed behaviour, and the impact. Use fictional or redacted data in reproductions.

Saved security evidence is local-only and cannot drive live issue writes. GitHub Actions requires verified same-repository publication. Managed reviews verify creator and repository identity before mutation. The composite may use the same token for both read and write operations.

Please keep credentials, private repository findings, and saved security exports out of public
issues. General bugs and improvements can be reported in the public issue tracker.

See the [security model](https://luisdza.github.io/recheck-ignores/security/) for permissions,
data handling and trust boundaries.
