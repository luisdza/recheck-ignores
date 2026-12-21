+++
title = "1. Standard library only, and gh for everything"
weight = 1
+++

## On this page

- Why recheck uses no Python packages, and calls GitHub only through the `gh` program.

## Before you read

- [Architecture](@/architecture.md).

## Summary

recheck uses only Python's standard library, and reads and writes GitHub only through `gh`, the
GitHub command-line program. GitHub-hosted runners already have both, so the action needs no
install step and has no dependencies to pin, update or trust. The cost is hand-written GitHub
queries, and file formats limited to what the standard library can read.

## Context

The action runs on every schedule in other people's repositories, with a token that can read their
security findings. Each dependency is code that runs with that token, and a version that must be
pinned and updated. GitHub-hosted runners include Python 3 and `gh`.

## Decision

- No Python packages: only the standard library.
- Every call to GitHub goes through `gh`, run as a program with a list of arguments.
- Python 3.10 is the oldest version supported.

## Alternatives considered

- **A GitHub client library**, such as PyGithub: less code, but an install step and a dependency
  with the token.
- **A Docker or JavaScript action:** a packaged environment, but a much larger set of code to trust
  and update.

## Consequences

- **Good:** nothing to install, so the action starts at once; nothing to update; little code to
  trust.
- **Good:** `gh` handles authentication and pagination.
- **Bad:** GitHub GraphQL queries and response parsing are written by hand.
- **Bad:** configuration must be in a format the standard library reads. YAML is not one, and TOML
  needs Python 3.11. See [decision 5](@/design/05-shared-assumptions-json-with-expiry.md).
- **Bad:** a self-hosted runner without `gh` cannot run the action.

## When to revisit

- If GitHub-hosted runners stop including `gh`.
- If Python 3.10 support is dropped, which makes TOML available.

## Check your understanding

1. Why can the shared-assumptions file not be YAML?

    <details><summary>Answer</summary>

    Python's standard library has no YAML parser, and recheck uses only the standard library. See
    [Consequences](#consequences).

    </details>

## Related pages

- [Decision 5: shared assumptions in JSON](@/design/05-shared-assumptions-json-with-expiry.md).
