+++
title = "recheck-ignores"
sort_by = "weight"
+++

## On this page

- What recheck is for, in one sentence.
- An example: an exception found to be wrong on day two.
- What recheck does, and what it does not do.
- The four rules the design follows.
- Reading paths: which pages to read for your question.

## Before you read

Nothing. A term that links to the [glossary](@/glossary.md) is defined there.

## Summary

recheck tests the reason behind each security [exception](@/glossary.md#exception), not only its
age. It is a GitHub Action that reads a repository's security data from GitHub, finds every
[decision](@/glossary.md#decision) not to fix something, tests the
[assumptions](@/glossary.md#assumption) each decision names, and keeps one issue for each decision
whose reason may no longer hold. A person decides what to do; recheck changes nothing on GitHub
except those issues.

## The idea

Every security exception rests on a reason, such as "only used by the tests", "no fix exists" or
"the firewall blocks it". Most tools ask for another look when an exception reaches a fixed age.
recheck asks whether the reason is still true, on every run, using data GitHub already has.

### Generated review issue

This issue was created by recheck in a public test repository from a synthetic security finding.
It shows the decision, the assumption it could not verify, and a link to the original alert.

[![GitHub review issue showing the synthetic finding, assumptions, review signals and history](images/integration-issue.webp)](https://github.com/luisdza/recheck-ignores-integration/issues/1)

The [external report-only run](https://github.com/luisdza/recheck-ignores-integration/actions/runs/50827949619)
read four of five sources before issue creation was enabled.

### Example: an exception found to be wrong on day two

```text
Day 0  alice dismisses a lodash alert: "Only used by the test suite. assumes: dev-only"
       The usual review is in 90 days.
Day 1  dev-only: supported (every alert for lodash is development-scoped)
Day 2  lodash becomes a runtime dependency
       dev-only: contradicted, so an issue opens, 88 days before the review was due
```

This example is a test:
[`test_a_90_day_exception_is_invalidated_on_day_two`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

## What recheck does

### System context

This diagram shows where recheck's data comes from, and what it produces.

```mermaid
flowchart LR
  alerts([Dependabot alerts])
  prs([Dependabot pull requests])
  code([Code scanning alerts])
  secrets([Secret scanning alerts])
  sbom([SBOM])
  shared([Shared-assumptions file])
  action[recheck action]
  summary>Job summary]
  issues>One issue per flagged decision]
  person((A person))
  alerts & prs & code & secrets & sbom & shared --> action
  action --> summary
  action --> issues
  issues --> person
  summary --> person
```

The same information as a list:

1. recheck reads six things from GitHub: Dependabot alerts, Dependabot pull requests, code
   scanning alerts, secret scanning alerts, the [SBOM](@/glossary.md#sbom), and the repository's
   shared-assumptions file, if it has one.
2. It writes a report to the workflow run's job summary.
3. It opens, edits and closes one issue for each [flagged](@/glossary.md#trigger) decision.
4. A person reads the issues and the report, and decides what to do.

### What recheck is not

- **It is not a vulnerability scanner.** It reads the alerts that GitHub's own tools raised. It
  finds no vulnerabilities itself.
- **It is not a governance, risk and compliance (GRC) platform.** It has no database and no
  dashboard. Decisions stay where they were made: in GitHub.

## The four design rules

| Rule | What it means in practice |
|---|---|
| Dependency-light | The action uses the Python standard library and the GitHub CLI, `gh`, and nothing else. See [decision 1](@/design/01-standard-library-and-gh.md). |
| GitHub-native | Everything is read from, and written to, GitHub: alerts, pull request comments, issues and files in the repository. |
| Evidence-source agnostic | Each assumption is tested through one small interface, so a new kind of evidence can be added without changing the rest. |
| A person decides | recheck flags; it never dismisses, reopens, fixes or merges anything. See [decision 2](@/design/02-issues-only.md). |

## Reading paths

Pick the path that matches your question, and read its pages in order.

| Your question | Pages, in order | Time |
|---|---|---|
| What does it do? | This page, then the [glossary](@/glossary.md)'s first table, then [Architecture](@/architecture.md) | About 15 minutes |
| How do I set it up? | [How-to guides](@/guides.md), then [Troubleshooting](@/troubleshooting.md) if a step does not give the expected result | About 15 minutes |
| How do I change the code? | [Architecture](@/architecture.md), then [How it is tested](@/testing.md), then the [glossary](@/glossary.md) | About 40 minutes |
| How does it decide what to flag? | [Decisions and triggers](@/decisions-and-triggers.md), then [Assumptions and states](@/assumptions.md), then [Worked examples](@/examples.md) | About 40 minutes |
| What happens to the issues? | [The issue lifecycle](@/issue-lifecycle.md) | About 15 minutes |
| Can I trust it with private data? | [Security model](@/security.md) | About 15 minutes |
| Why is it built this way, and what is missing? | [Design decisions](@/design/_index.md), then [Limits and open questions](@/limits.md) | About 30 minutes |
| Do I understand it? | [Test your understanding](@/self-test.md), and the **Check your understanding** questions at the end of each page | About 30 minutes |

> **Note:** The docs build checks these pages against the code: the triggers, the assumptions,
> the inputs, every test they name, every diagram, and every output on the
> [worked examples](@/examples.md) page. [How it is tested](@/testing.md#what-the-docs-checks-catch)
> lists what each check catches.

## Check your understanding

1. An exception is 30 days old and its review period is 90 days. Can recheck still ask for
   another look? Why?

    <details><summary>Answer</summary>

    Yes. recheck tests the reason, not only the age. If an assumption the decision names is
    contradicted, the decision is flagged on that run. See [The idea](#the-idea).

    </details>

2. Does recheck dismiss an alert or merge a pull request when it is sure?

    <details><summary>Answer</summary>

    No. It only opens, edits and closes its own issues; a person decides. See
    [The four design rules](#the-four-design-rules).

    </details>

3. Where does recheck get its information about vulnerabilities?

    <details><summary>Answer</summary>

    From the alerts GitHub's own tools raised: Dependabot, code scanning and secret scanning.
    recheck is not a scanner. See [What recheck is not](#what-recheck-is-not).

    </details>

## Related pages

- [Glossary](@/glossary.md)
- [Architecture](@/architecture.md)
- [Test your understanding](@/self-test.md)
