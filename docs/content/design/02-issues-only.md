+++
title = "2. Issues are the only thing recheck writes"
weight = 2
+++

## On this page

- Why recheck never dismisses, reopens or fixes anything, and only writes issues.

## Before you read

- [The issue lifecycle](@/issue-lifecycle.md).

## Summary

recheck reads security data and writes only issues. It never dismisses or reopens an alert,
comments on a pull request, or changes code. A person decides what to do about each flagged
decision. This keeps the read token read-only and every change reversible, at the cost of needing
someone to act on the issues.

## Context

A decision not to fix something belongs to a person who knows the system. recheck can show that a
reason may no longer hold, but it cannot know the right response: fix it, decide again, or accept
the risk with a new reason.

## Decision

- The read token only reads.
- The issues token is used only to write issues and labels, in one repository.
- recheck never changes alerts, pull requests or code.

## Alternatives considered

- **Reopen a dismissed alert** when its reason fails: it would undo a person's decision without
  asking them.
- **Fail a build or a pull request check:** it would block unrelated work on a security decision.
- **Comment on the Dependabot pull request:** it would scatter the review across many places.

## Consequences

- **Good:** least privilege: a leaked read token cannot change anything.
- **Good:** nothing recheck does needs undoing, except closing an issue.
- **Bad:** if nobody reads the issues, nothing changes.
- **Bad:** issues can accumulate in a repository with many old decisions.

## When to revisit

- If teams consistently leave the issues unread, which would suggest the output needs to reach
  people somewhere else.

## Check your understanding

1. An assumption is contradicted. Does recheck reopen the alert?

    <details><summary>Answer</summary>

    No. It opens or updates an issue, and a person decides. See [Decision](#decision).

    </details>

## Related pages

- [Security model](@/security.md), for the tokens.
