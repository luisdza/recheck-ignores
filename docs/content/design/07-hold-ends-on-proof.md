+++
title = "7. A hold ends only on proof"
weight = 7
+++

## On this page

- Why a held-back update ends only when a later pull request proves the held version was reached.

## Before you read

- [Held-back updates in full](@/decisions-and-triggers.md#held-back-updates-in-full).

## Summary

A held-back update ends only when a later pull request was merged at or past the held version, when
a later pull request updates from it, or when the SBOM shows it installed. For versions that
cannot be compared, such as commit SHAs, the version must match exactly. The order in which pull
requests arrive is not proof, because Dependabot can propose a lower version after a higher one.

## Context

After `@dependabot ignore this major version`, Dependabot goes on to propose lower versions. A
review of an earlier version of this code found that merging one of those lower versions ended the
hold on the higher one, so a real decision disappeared.

## Decision

- **Comparable versions:** a later merged version at or past the held one ends the hold.
- **Versions that cannot be compared:** only an exact match ends the hold.
- **Any version:** a later pull request that updates from the held version ends it, because the
  held version must have been installed.

A removed dependency never provides this proof. It is not treated as an ended hold: a person can
[retire it](@/decisions-and-triggers.md#retiring-a-removed-dependency), which also needs an SBOM
that lists none of its packages.

## Alternatives considered

- **Order of arrival:** treat a later pull request as newer. Simple, but wrong after an ignore.
- **Merge date:** the same problem as order of arrival.

## Consequences

- **Good:** a lower version merged later never hides a decision.
- **Bad:** for an action pinned by commit SHA, a real upgrade to a different SHA keeps the hold
  until a later pull request updates from the held SHA, or the SBOM shows it.
- **Asymmetry, on purpose:** `newer_version` treats a SHA it cannot compare as newer. A wrong guess
  there only asks a person to look again; a wrong guess here would hide a decision.

## When to revisit

- If commit SHAs could be ordered, such as by reading commit dates.

## Check your understanding

1. Why may `newer_version` guess, when ending a hold may not?

    <details><summary>Answer</summary>

    A wrong `newer_version` only asks for another look, but wrongly ending a hold hides a decision.
    See [Consequences](#consequences) and
    [`test_a_lower_unparseable_version_merged_later_does_not_end_the_hold`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

## Related pages

- [Decisions and triggers](@/decisions-and-triggers.md#newer-version).
