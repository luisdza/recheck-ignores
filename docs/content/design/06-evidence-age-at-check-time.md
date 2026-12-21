+++
title = "6. Evidence age is judged at check time"
weight = 6
+++

## On this page

- Why evidence is judged fresh or stale as of when the run checks it, not when it was pulled.

## Before you read

- [Assumptions and states](@/assumptions.md#evidence-that-is-missing-or-old).

## Summary

An assumption's evidence is judged fresh or stale as of the moment the run checks it. A pull saved
20 days ago and analysed today has evidence 20 days old, which is older than the default 7 days, so
it cannot support an assumption. A saved pull shows what was true when it was pulled, not that it is
still true.

## Context

`--save` keeps a pull, and `--load` analyses it again later, such as to compare policies. Ages of
decisions are counted to when the data was pulled, so a saved pull's report is reproducible.

## Decision

- Decision ages, such as `decided 120 days ago`, are counted to the time of the pull.
- Evidence age is counted to the time of the check, which is when the run happens.
- Evidence older than `evidence-days` (default 7) makes an assumption unknown, with
  `evidence_stale`.

## Alternatives considered

- **Judge evidence at pull time:** a saved pull from months ago would support assumptions as if it
  were current.

## Consequences

- **Good:** an old pull can never vouch for an assumption today.
- **Bad:** analysing an old pull again gives `unknown` where the original run gave `supported`, so
  its states cannot be reproduced exactly.
- **Neutral:** live runs are not affected, because the pull and the check are moments apart.

## When to revisit

- If saved pulls are used to reproduce past states, such as for an audit.

## Check your understanding

1. A saved pull from yesterday is analysed today, with the default settings. Is its evidence stale?

    <details><summary>Answer</summary>

    No. It is 1 day old, and only evidence older than 7 days is stale. See [Decision](#decision).

    </details>

## Related pages

- [Assumptions and states](@/assumptions.md).
