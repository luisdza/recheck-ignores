+++
title = "5. Shared assumptions in JSON, each with an expiry"
weight = 5
+++

## On this page

- Why the shared-assumptions file is JSON, and why every definition must expire.

## Before you read

- [Assumptions and states](@/assumptions.md#shared-assumptions).

## Summary

Shared assumptions are defined in `.github/recheck-assumptions.json`, and each one must have an
`expires` date. JSON is the only configuration format the standard library reads on every
supported Python version. An expiry is required because nothing recheck reads can test a
compensating control, so the date is the only limit on how long it is trusted.

## Context

Many exceptions can rest on one control, such as a firewall rule. recheck has no evidence about the
control itself. Without a limit, a control recorded once would be trusted for ever.

## Decision

- The file is JSON: a map from each name to its `description`, an optional `owner`, and `expires`.
- `expires` is required. Until that date the assumption is an unverified attestation with status `unknown`. After it, every
  decision that names it gets `review_due`.

## Alternatives considered

- **YAML:** easier to write and allows comments, but needs a package. See
  [decision 1](@/design/01-standard-library-and-gh.md).
- **TOML:** in the standard library from Python 3.11, but recheck supports 3.10.
- **An optional expiry:** less work to write, but a control could be trusted for ever.
- **A test for each control:** see the [limits page](@/limits.md#not-built).

## Consequences

- **Good:** no package; every definition has an owner of its expiry date.
- **Bad:** JSON has no comments, so the description holds every note.
- **Bad:** one syntax error makes every assumption in the file unknown.

## When to revisit

- When Python 3.10 support is dropped: TOML allows comments.
- If a control's evidence becomes readable, such as a firewall rule through an API.

## Check your understanding

1. The file has a missing comma. What happens to the decisions that name its assumptions?

    <details><summary>Answer</summary>

    The file will not parse, so every assumption in it is unknown, with `evidence_unavailable`. See
    [Consequences](#consequences) and
    [`test_a_file_that_will_not_parse_names_the_line`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

## Related pages

- [Limits and open questions](@/limits.md#open-questions), for whether an untested control should
  count as supported.
