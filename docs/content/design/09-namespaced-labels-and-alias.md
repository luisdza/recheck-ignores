+++
title = "9. Namespaced labels, and an alias for a renamed trigger"
weight = 9
+++

## On this page

- Why the kind labels start with `recheck:`.
- Why a renamed trigger keeps its old name as an alias.

## Before you read

- [The issue lifecycle](@/issue-lifecycle.md#labels).

## Summary

recheck creates its labels on every run, overwriting their colour and description, so its labels
start with `recheck:` to avoid overwriting a label the repository already uses. When a trigger is
renamed, its old name is kept as an alias, so existing issues are retitled silently and their
fingerprints and histories still match.

## Context

- `gh label create --force` overwrites an existing label's colour and description. A repository
  could already have a label named `risk accepted`.
- `likely_exploited` was renamed to `elevated_exploitation_probability`, because the trigger is
  based only on an EPSS forecast. Every open issue with it had the old name in its title.

## Decision

- Kind labels are `recheck: risk accepted` and `recheck: untriaged`.
- A table maps each old trigger name to its new one. The title is updated by a silent edit, and the
  fingerprint is calculated with the old name.

## Alternatives considered

- **Plain label names:** shorter, but could overwrite a team's own label.
- **Rename without an alias:** every affected issue would get a comment, because the title changed.

## Consequences

- **Good:** no team's labels are changed; a rename notifies nobody.
- **Bad:** the alias table must be kept until no issue uses an old name.

## When to revisit

- At a new major version, when the alias table can be emptied.

## Check your understanding

1. A trigger is renamed. Does each open issue that has it get a comment?

    <details><summary>Answer</summary>

    No. The alias makes the retitle a silent edit. See [Decision](#decision) and
    [`test_a_renamed_trigger_retitles_old_issues_without_commenting`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

## Related pages

- [Decision 11: one major tag](@/design/11-one-major-tag.md).
