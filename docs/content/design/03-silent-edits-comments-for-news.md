+++
title = "3. Silent edits for drift, comments for news"
weight = 3
+++

## On this page

- Why an issue is edited without a comment when only ages and scores change, and gets a comment
  for news.

## Before you read

- [The issue lifecycle](@/issue-lifecycle.md).

## Summary

Recheck leaves the issue unchanged when only ages or EPSS scores drift. The current report contains these observations. It posts a comment only for news, which it detects with a fingerprint
that leaves those details out. An edit notifies nobody and a comment notifies every subscriber, so
a notification means something happened.

## Context

recheck runs daily. Trigger explanations contain ages, such as `decided 120 days ago`, which change
every day. A red-team review found that, before this decision, every open issue got a comment
every day, so subscribers learned to ignore them.

## Decision

- An issue's fingerprint is a hash of what a person would want to hear about: the subject, link,
  decider, decision date, reason, and each trigger with its explanation, with numbers of days and
  EPSS percentages removed.
- A new title or a new fingerprint is news: comment, then edit.
- Update reconciliation metadata and labels when required. Drift alone causes no issue write.
- The comment goes before the edit, so a failed comment is retried on the next run.

## Alternatives considered

- **Comment on every change:** the noise that caused the problem.
- **Never update an open issue:** ages and scores in it would go out of date.
- **Leave ages out of the issue:** a reader would lose how old the decision is.

## Consequences

- **Good:** notifications are rare and meaningful.
- **Good:** the current report contains updated numbers.
- **Bad:** the list of what counts as drift, numbers of days and EPSS percentages, must be kept up
  to date when trigger texts change.
- **Bad:** an EPSS score rising from 12% to 80% is not news on its own, because the trigger was
  already there.

## When to revisit

- If someone misses a change they needed to hear about, such as a large EPSS rise.

## Check your understanding

1. An EPSS score moves from 12% to 80%, and nothing else changes. Is anyone notified?

    <details><summary>Answer</summary>

    No. EPSS percentages are left out of the fingerprint, and the title does not change. See
    [Decision](#decision) and [Consequences](#consequences).

    </details>

## Related pages

- [The issue lifecycle](@/issue-lifecycle.md#what-counts-as-news).
