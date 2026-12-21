+++
title = "4. The state goes in the body, not the title"
weight = 4
+++

## On this page

- Why a decision's state is shown inside its issue, and not in the issue's title.

## Before you read

- [Assumptions and states](@/assumptions.md#decision-states).

## Summary

A decision's state, such as `contradicted`, is shown in the issue body and in the report, but not
in the issue title. A title change is news, which posts a comment. Putting the state in the title
would have posted a comment on every existing issue when the feature shipped.

## Context

States were added after recheck had already opened issues in other repositories. The title is
part of what counts as news.

## Decision

- The state appears in the issue body, as `State: contradicted`, and in each history line.
- The report's table of every decision has a State column.
- The title keeps the decision's ID, subject and trigger names.

## Alternatives considered

- **In the title:** visible in the issue list, but one comment on every existing issue at upgrade.
- **As a label:** the issue list could be filtered by state, but the label would change whenever
  the state did, and each change adds an event to the issue's timeline.

## Consequences

- **Good:** upgrading added the state to existing issues by a silent edit.
- **Bad:** the issue list cannot be filtered by state.

## When to revisit

- If people need to find every `contradicted` decision across issues.

## Check your understanding

1. Why would a state in the title have caused comments on upgrade?

    <details><summary>Answer</summary>

    A new title is news, and news posts a comment. See [Summary](#summary) and
    [`test_upgrading_adds_the_state_to_existing_issues_without_commenting`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

## Related pages

- [Decision 3: silent edits for drift, comments for news](@/design/03-silent-edits-comments-for-news.md).
