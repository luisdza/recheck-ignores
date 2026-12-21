+++
title = "8. The closer's own reason is trusted"
weight = 8
+++

## On this page

- Why the person who closed a Dependabot pull request has their own comment trusted, whatever
  association GitHub reports for them.

## Before you read

- [Whose comments are trusted](@/security.md#whose-comments-are-trusted).

## Summary

A comment counts as a reason only if GitHub reports its author as `OWNER`, `MEMBER` or
`COLLABORATOR`, with one exception: the person who closed the pull request. Closing needs triage
access, so the closer is trusted. Without the exception, a member whose organisation membership is
private lost every reason they wrote.

## Context

GitHub reports a comment author's association as seen by the token that asks. A member whose
organisation membership is private appears to the workflow's token as `CONTRIBUTOR` or `NONE`. A
real run found two held-back updates flagged with `no_reason`, although the closer had commented on
both. That was fixed in pull request #5.

## Decision

- The closer's own comments, if they are not a bot, count as the reason.
- Everyone else needs `OWNER`, `MEMBER` or `COLLABORATOR`.
- Only the decider's words become the reason.

## Alternatives considered

- **Require a trusted association for everyone:** loses the reasons of private members.
- **Ask GitHub for organisation membership:** needs a permission to read the organisation, which the
  run's token does not have.
- **Trust every comment:** anyone could write a decision's reason.

## Consequences

- **Good:** private members' reasons are kept.
- **Limit:** a possible ignore command close in time to a Dependabot closure is flagged for review. Timing does not prove who authorised the closure, so an untrusted author's rationale is still excluded. See [Gaps not yet fixed](@/security.md#gaps-not-yet-fixed).

## When to revisit

- When fixing the gap for `@dependabot` commands.

## Check your understanding

1. A private member closes a pull request with a comment. Does their comment become the reason?

    <details><summary>Answer</summary>

    Yes, because they are the closer. See [Decision](#decision) and
    [`test_the_closers_reason_counts_when_their_org_membership_is_private`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

## Related pages

- [Security model](@/security.md).
