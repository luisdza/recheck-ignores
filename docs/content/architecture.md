+++
title = "Architecture"
weight = 20

[extra]
group = "How it works"
+++

## On this page

- The five modules, what each one is responsible for, and what each must not do.
- Which module uses which.
- What happens, in order, during one run.
- The shape of a [pull](@/glossary.md#pull).
- What happens when a [source](@/glossary.md#source) cannot be read.
- How a new kind of [evidence](@/glossary.md#evidence) would be added.

## Before you read

- [Home](@/_index.md), for what recheck is for.
- The [glossary](@/glossary.md), for the terms.

## Summary

recheck is five Python modules in `recheck/`, run by one composite action. One run reads the
data, verifies the source and workflow publication audience, analyses the
data into [decisions](@/glossary.md#decision), writes a report, and then keeps the issues in step.
A source that cannot be read is reported, never closes an issue, and never supports an
[assumption](@/glossary.md#assumption). The assumption checks read evidence through one small
interface, so they do not depend on where the evidence comes from.

## The modules

| Module | Responsible for | Must not | Main functions |
|---|---|---|---|
| `github_pull.py` | Reading everything from GitHub with `gh`, and saying why a source could not be read | Interpret the data | `pull`, `dependabot_prs`, `shared_assumptions`, `check_issue_destination` |
| `analyse.py` | Turning a pull into decisions, each with its [triggers](@/glossary.md#trigger), [kind](@/glossary.md#kind) and [state](@/glossary.md#state) | Call GitHub, or change anything | `analyse`, `Policy`, `Decision`, `Rules`, `read_evidence` |
| `assumptions.py` | Reading assumption names from a reason, and testing each against evidence | Import any other recheck module | `references`, `check`, `check_one`, `load_shared`, `BUILTINS` |
| `issues.py` | Opening, editing and closing issues, and deciding what is [news](@/glossary.md#news) | Decide what is flagged | `sync`, `title`, `body`, `state`, `worth_a_comment`, `safe_markdown` |
| `recheck.py` | The command line: reading the inputs, running the steps in order, and writing the report | Contain analysis rules | `main`, `report`, `publication_error`, `shared_section` |

### Which module uses which

This diagram shows the import between modules. An arrow points from the module that imports to
the module it imports.

```mermaid
flowchart TD
  recheck[recheck.py]
  pull[github_pull.py]
  analyse[analyse.py]
  assumptions[assumptions.py]
  issues[issues.py]
  recheck --> pull
  recheck --> analyse
  recheck --> assumptions
  recheck --> issues
  analyse --> assumptions
  issues -. type only .-> analyse
```

The same information as a list:

1. `recheck.py` imports all four other modules.
2. `analyse.py` imports `assumptions.py`.
3. `issues.py` imports the `Decision` type from `analyse.py`, for type checking only.
4. `github_pull.py` and `assumptions.py` import no other recheck module.

## One run, in order

This diagram shows the steps of one run, and which module does each.

```mermaid
sequenceDiagram
  participant W as Workflow
  participant R as recheck.py
  participant P as github_pull.py
  participant A as analyse.py
  participant S as assumptions.py
  participant I as issues.py
  W->>R: run, with the action's inputs
  R->>P: pull(repo)
  P-->>R: the pull: each source, or why it could not be read
  R->>R: publication_error: verify same repository identity
  R->>A: analyse(pull, policy)
  A->>S: check each decision's assumptions
  S-->>A: one check per named assumption
  A-->>R: decisions with triggers, kind and state
  R->>W: the report, to the log and the job summary
  R->>P: check_issue_destination
  R->>I: sync(decisions)
  I-->>R: counts: opened, updated, commented, closed, deferred, ambiguous, unresolved
```

The same information as a list:

1. The workflow runs `recheck.py` with the action's inputs.
2. `github_pull.py` reads every source. A source GitHub refuses is recorded with the reason.
   With `--load`, a [saved pull](@/glossary.md#pull) is read from a file instead.
3. `recheck.py` stops if the repository and workflow identities differ, or if
   it cannot tell. This happens before anything about the findings is printed.
4. `analyse.py` finds the decisions and their triggers, and asks `assumptions.py` to test the
   assumptions each decision's reason names.
5. `recheck.py` writes the report to the log, and to the job summary in GitHub Actions. With the
   `untriaged` input set to anything but `true`, untriaged decisions are left out first.
6. Only when issues are on (the `open-issues` input), `github_pull.py` checks that the source
   and destination repository are the same, and then `issues.py` reconciles trusted issues.

The SBOM uses GitHub’s asynchronous generation and fetch-report endpoints. A bounded poll follows processing responses, validates a repository-bound report ID and downloads the resulting SPDX document without GitHub credentials on an approved HTTPS host. Graph generation time is recorded separately from the pull time; actual underlying dependency observation time remains unknown. GitHub dependency graph coverage includes default-branch manifests, lock files and dependency submissions. An unavailable or incomplete graph leaves absence unknown.

## The shape of a pull

A pull is one JSON object. `--save` writes it to a file, and `--load` reads it back.

| Key | Holds |
|---|---|
| `repo` | The repository, as `OWNER/REPO` |
| `pulled_at` | When it was read, in UTC |
| `settings` | Whether the repository is private, its default branch, and its security settings |
| `dependabot_alerts` | A list of alerts, or `{"unavailable": why}` |
| `dependabot_prs` | A list of Dependabot pull requests, with their comments and reviews (initially the last 20, with a bounded follow-up read), or `{"unavailable": why}` |
| `code_scanning_alerts` | A list of alerts, or `{"unavailable": why}` |
| `secret_scanning_alerts` | A list of alerts, without the secret values, or `{"unavailable": why}` |
| `sbom` | The SBOM, or `{"unavailable": why}` |
| `shared_assumptions` | The text of `.github/recheck-assumptions.json`, `null` text if the file does not exist, or `{"unavailable": why}` |

> **Warning:** A saved pull holds a repository's security findings. Keep it private.

## When a source cannot be read

A source can be unavailable because it is turned off (for example, code scanning when Code
Security is not enabled), or because the token is not allowed to read it.

1. **Pull:** `github_pull.py` records `{"unavailable": why}` with GitHub's message.
2. **Analysis:** `analyse.py` finds no decisions in that source.
3. **Report:** the report shows the [coverage](@/glossary.md#coverage) first, and lists the
   source as unavailable with the reason.
4. **Assumptions:** an assumption whose evidence comes from that source is `unknown`, with the
   `evidence_unavailable` trigger. It is never `supported`.
5. **Issues:** issues for decisions from that source are left as they are. Losing a permission
   never closes an issue.

## How the assumption checks get their evidence

`assumptions.py` does not import `analyse.py`. It reads everything through two interfaces:

| Interface | Gives the checks | Filled in by |
|---|---|---|
| `Covered` | What one decision covers: its source, its alerts, its packages, and its pull requests | `Decision` in `analyse.py` |
| `Evidence` | What the run read: when each source was observed, which could not be read and why, the installed versions, each package's alerts, and EPSS scores | `read_evidence` in `analyse.py` |

To add a new kind of evidence:

1. Read it in `github_pull.py`, and add it to the pull under a new key.
2. Add a field for it to `Evidence`, and fill it in `read_evidence`.
3. Write a check that reads only that field, and add it to `BUILTINS` with the source it needs.

The checks themselves do not change when a source moves or changes shape.

## Check your understanding

1. The token loses permission to read Dependabot alerts. What happens to the open issue for
   `dependabot-alert-2`?

    <details><summary>Answer</summary>

    Nothing: it is left as it is. Issues from a source that could not be read are never
    closed. See [When a source cannot be read](#when-a-source-cannot-be-read).

    </details>

2. A private repository is checked by a workflow in a public repository. At which step does the
   run stop, and why that step?

    <details><summary>Answer</summary>

    Step 3, `publication_error`, before anything about the findings is printed. The log and
    job summary of a public repository's run are public. See
    [One run, in order](#one-run-in-order).

    </details>

3. You want a new assumption that reads data from a new GitHub API. Which modules change?

    <details><summary>Answer</summary>

    `github_pull.py` (to read it), `analyse.py` (to put it in `Evidence`) and
    `assumptions.py` (the check). `issues.py` and `recheck.py` do not change. See
    [How the assumption checks get their evidence](#how-the-assumption-checks-get-their-evidence).

    </details>

4. Which module may call GitHub?

    <details><summary>Answer</summary>

    `github_pull.py` reads from GitHub, and `issues.py` writes the issues. `analyse.py` and
    `assumptions.py` never call GitHub. See [The modules](#the-modules).

    </details>

## Related pages

- [Home](@/_index.md)
- [Glossary](@/glossary.md)
- [Diagram legend](@/legend.md)
