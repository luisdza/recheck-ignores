+++
title = "Design decisions"
sort_by = "weight"

[extra]
group = "Thinking it through"
+++

## On this page

- The decisions made while building recheck, one page each.
- What each page records.

## Before you read

- [Architecture](@/architecture.md).

## Summary

Each page records one decision: the context, the decision, the alternatives considered, the
consequences, good and bad, and what would make it worth revisiting. They are written so the
reasoning can be checked and challenged later, rather than remembered. Pages elsewhere on this site
link to the decision behind what they describe.

## The decisions

| # | Decision |
|---|---|
| 1 | [Standard library only, and `gh` for everything](@/design/01-standard-library-and-gh.md) |
| 2 | [Issues are the only thing recheck writes](@/design/02-issues-only.md) |
| 3 | [Silent edits for drift, comments for news](@/design/03-silent-edits-comments-for-news.md) |
| 4 | [The state goes in the body, not the title](@/design/04-state-in-the-body.md) |
| 5 | [Shared assumptions in JSON, each with an expiry](@/design/05-shared-assumptions-json-with-expiry.md) |
| 6 | [Evidence age is judged at check time](@/design/06-evidence-age-at-check-time.md) |
| 7 | [A hold ends only on proof](@/design/07-hold-ends-on-proof.md) |
| 8 | [The closer's own reason is trusted](@/design/08-closer-reason-trusted.md) |
| 9 | [Namespaced labels, and an alias for a renamed trigger](@/design/09-namespaced-labels-and-alias.md) |
| 10 | [Auto-dismissed alerts grouped by ecosystem and scope](@/design/10-auto-dismissed-grouping.md) |
| 11 | [One major tag, `v1`, that moves](@/design/11-one-major-tag.md) (superseded by 13) |
| 12 | [Evidence, claims and review are kept apart](@/design/12-evidence-claim-review-model.md) |
| 13 | [Exact version tags, and no tag that moves](@/design/13-exact-version-tags.md) |

Each page has the same parts: **Context**, **Decision**, **Alternatives considered**,
**Consequences** and **When to revisit**.

## Check your understanding

1. Where would you record a new decision, such as dropping Python 3.10?

    <details><summary>Answer</summary>

    As a new page in this section, with the same parts as the others. See
    [The decisions](#the-decisions).

    </details>

## Related pages

- [Limits and open questions](@/limits.md), for decisions not yet made.
