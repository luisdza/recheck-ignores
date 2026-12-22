+++
title = "11. One major tag, v1, that moves (superseded)"
weight = 11
+++

**Superseded** on 2026-12-22 by
[decision 13: exact version tags, and no tag that moves](@/design/13-exact-version-tags.md). This
page records the decision as it was.

## On this page

- How releases reach callers, and how a caller can control when they do.

## Before you read

- Nothing.

## Summary

Callers use the action as `luisdza/recheck-ignores@v1`. A release moves the `v1` tag to a newer
commit, so every caller gets it on their next run. A caller who wants to choose when can pin the
commit, by its hash or in a lock file. A change that would break callers needs a new tag, `v2`.

## Context

A composite action is used by its Git reference. Callers expect `v1` to keep working, and expect
fixes without changing their workflow. A permanent release tag lets callers select a specific version and gives Marketplace a stable release reference.

## Decision

- One moving major tag, `v1`, for compatible stable releases.
- Each stable release also gets a permanent semantic version tag (`v1.0.0`, `v1.1.0`, and so on).
- Every move of `v1` is dated in `CHANGELOG.md`, with the commit it points at.
- A breaking change gets `v2`.

## Alternatives considered

- **A tag for each release only,** such as `v1.4.0`: callers would need to update their workflow
  for every fix.
- **Commit hashes only:** the safest for callers, and still possible, but every update is manual.

## Consequences

- **Good:** callers get fixes without changing anything.
- **Bad:** callers get changes without choosing to. Each release must avoid surprising them, such as
  by editing issues silently rather than commenting.
- **Bad:** a caller with a lock file stays on the old commit until they update the lock file.

## When to revisit

- At the first change that would break callers. See the
  [`v2` question on the limits page](@/limits.md#open-questions).

## Check your understanding

1. `v1` moves. Does a caller who pinned the commit in a lock file get the new version?

    <details><summary>Answer</summary>

    No, not until they update the lock file. See [Consequences](#consequences).

    </details>

## Related pages

- [Decision 13: exact version tags, and no tag that moves](@/design/13-exact-version-tags.md),
  which replaced this one.
- [Decision 9: namespaced labels and an alias](@/design/09-namespaced-labels-and-alias.md).
