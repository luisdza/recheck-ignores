+++
title = "10. Auto-dismissed alerts grouped by ecosystem and scope"
weight = 10
+++

## On this page

- Why auto-dismissed alerts are one decision per ecosystem and dependency scope.

## Before you read

- [Auto-dismissed alerts](@/decisions-and-triggers.md#auto-dismissed-alerts).

## Summary

Alerts dismissed by a Dependabot auto-triage rule are grouped into one decision per ecosystem and
dependency scope, such as npm and development. GitHub does not say which rule dismissed an alert,
and rules filter mainly on those two things, so the group stands in for the rule. A group is flagged
only when it contains a high or critical alert, or one with an elevated EPSS score.

## Context

A first version counted every auto-dismissed alert as a decision made by a person. A red-team review
found this wrong: a rule is set up once and is never decided again, so per-alert ages and
`no_reason` said nothing useful.

## Decision

- One decision per ecosystem and scope, with ID `dependabot-auto-dismissed-<ecosystem>-<scope>`.
- Decided by `auto-triage rule`.
- Flagged by `auto_dismissed_severe` and `elevated_exploitation_probability` only.

## Alternatives considered

- **One decision per alert:** many issues, each about an age that means nothing for a rule.
- **Leave auto-dismissed alerts out:** a rule that dismisses critical alerts would be invisible.

## Consequences

- **Good:** one issue per likely rule, about what the rule dismissed.
- **Bad:** two rules with the same ecosystem and scope share one decision.
- **Bad:** a rule that filters on something else, such as severity, does not match a group.

## When to revisit

- If GitHub's API says which rule dismissed an alert.

## Check your understanding

1. An auto-triage rule dismissed 30 low npm development alerts, a year ago. Is the group flagged?

    <details><summary>Answer</summary>

    No, unless one has an elevated EPSS score: none is high or critical, and age does not flag a
    rule. See [Decision](#decision) and
    [`test_auto_dismissed_alerts_are_one_decision_per_rule_flagged_only_when_severe`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

## Related pages

- [Limits and open questions](@/limits.md).
