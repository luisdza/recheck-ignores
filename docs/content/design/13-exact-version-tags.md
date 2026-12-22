+++
title = "13. Exact version tags, and no tag that moves"
weight = 13
+++

## On this page

- How releases reach callers, and why no tag moves.

## Before you read

- [Decision 11](@/design/11-one-major-tag.md), which this replaces.

## Summary

Each release is a version tag, such as `v1.2.0`, that never moves. Callers pin one, and Dependabot's
`github-actions` updates propose each new release as a pull request. The moving `v1` tag was removed
after v1.2.0.

## Context

Decision 11 moved one tag, `v1`, to each release, so callers got fixes without changing anything.
In practice that gave no review before new code ran, and it hid releases from the places that
should test them: the integration fixture stayed pinned to an old commit through three releases,
and v1.2.0 reached every `v1` caller before the fixture ran it. GitHub Actions has no "latest"
reference, so the choice is between a tag that moves and tags that do not.

## Decision

- Each release gets a permanent semantic version tag. No tag moves or is deleted.
- The `v1` tag is removed. Searching GitHub's code found no caller outside the maintainer's own
  repositories.
- The README, the guides and the examples name the newest release. The docs check fails until they
  all do, so each release updates what callers copy.
- Before a release is tagged, the integration fixture runs on its commit.
- A breaking change gets a new major version, such as `v2.0.0`.

## Alternatives considered

- **Keep `v1` moving** (decision 11): callers change nothing, but new code runs without review, and
  nothing ties a release to testing it.
- **`@main`:** always the newest code, but every merge reaches callers, released or not.
- **Freeze `v1` at v1.2.0 instead of removing it:** nothing would break, but a tag that looks
  current while it is not misleads more than one that fails clearly.

## Consequences

- **Good:** callers choose when new code runs, in a pull request that says what changed.
- **Good:** a release cannot leave the README or the examples on an older version.
- **Bad:** callers without Dependabot's `github-actions` updates stay on the version they copied.
- **Bad:** a workflow that still says `@v1` fails with "unable to resolve action" until it is
  changed.

## When to revisit

- If GitHub Actions adds a way to follow the latest release with a review step.

## Check your understanding

1. A caller pins `v1.2.0` and has Dependabot's `github-actions` updates. `v1.3.0` is released. What
   happens?

    <details><summary>Answer</summary>

    Dependabot opens a pull request that changes the pin to `v1.3.0`, after its cooldown. Nothing
    runs the new code until it is merged. See [Consequences](#consequences).

    </details>

## Related pages

- [Release a new version](@/guides.md#release-a-new-version).
- [Pin the action and keep it current](@/guides.md#pin-the-action-and-keep-it-current).
