+++
title = "Troubleshooting"
weight = 12

[extra]
group = "Using it"
+++

## On this page

- What to do when a run stops with an error.
- What to do when the report or an issue says something unexpected.
- What to do when an issue does not open, change or close as expected.
- What to do when the action does not run the version you expect.

## Before you read

- [How-to guides](@/guides.md), for the setup these problems come from.
- [The issue lifecycle](@/issue-lifecycle.md), for what each run does to the issues.

## Summary

Each table below has one row per symptom, with its cause and the fix. Quoted messages are the
exact text recheck prints, with the repository names as placeholders. Start with the table that
matches what you see. If a symptom is not listed, the [limits page](@/limits.md) lists what
recheck does imperfectly.

## The run stops with an error

| What you see | Cause | Fix |
|---|---|---|
| `Cannot read OWNER/REPO: ...` | The repository name is wrong, or the read token cannot see it. | Check the `repo` input. For another repository, pass a `read-token` that can read it. |
| `Refusing to report on private repository OWNER/REPO in a workflow run of OWNER/OTHER, whose logs and job summary are not private` | The checked repository is private, and the workflow runs in a public repository. The report would publish its findings. | Run the workflow in a private repository. See the [security model](@/security.md). |
| `Cannot verify that a workflow run of OWNER/OTHER keeps the report on OWNER/REPO private; not reporting` | Neither token could see whether the workflow's repository is public. recheck refuses rather than risk it. | Give the read token or the issues token access to the workflow's repository. |
| `Refusing to open issues for private repository OWNER/REPO in public repository OWNER/ISSUES` | `issues-repo` is public, and the checked repository is private. | Set `issues-repo` to a private repository. |
| `Cannot verify repository visibility before opening issues` | A token could not see the checked repository or the issues repository. | Give the read token access to the checked repository, and the issues token access to the issues repository. |
| An error from `gh issue create` or `gh label create` about permissions | The job lacks `issues: write`. | Keep the example workflow's `permissions:` block. See [Add recheck to a repository](@/guides.md#add-recheck-to-a-repository). |

## The report says something unexpected

| What you see | Cause | Fix |
|---|---|---|
| A source shows as `unavailable (Resource not accessible by integration)` | The token may not read that source. The run's own token never reads secret scanning alerts. | For secret scanning, pass a fine-grained `read-token`. For other sources, check the workflow's `permissions:` block. |
| A source shows as unavailable, and the message says it is not enabled | The feature is turned off in the repository's settings. | Turn on code scanning, or the dependency graph, under **Settings**, **Code security**. |
| Code scanning is unavailable with `no analysis found` on a new repository | GitHub has not processed a code scanning analysis yet. | Wait for a scan to finish, then run recheck again. The first external integration run had three available sources; after a synthetic analysis was processed it had four. |
| A newly added dependency has no Dependabot alerts yet | GitHub may still be updating the dependency graph or processing advisories. | Check **Security and quality**, wait for graph processing and rerun report-only mode. |
| `**Coverage: N of 5 sources checked.**` with N below 5 | At least one source was unavailable. Results cover only the others. | Read the coverage table: each unavailable source says why. |
| `` `.github/recheck-assumptions.json` could not be read (...) `` | The token could not read the file. A missing file is not an error: its assumptions are reported as not known instead. | Give the read token read access to Contents. |

## A decision says something unexpected

| What you see | Cause | Fix |
|---|---|---|
| `closed without a comment` on a held-back update whose closer did comment | The caller runs a version from before 2026-12-21, and the closer's organisation membership is private. | Move the pin: see [Pin the action and keep it current](@/guides.md#pin-the-action-and-keep-it-current). |
| The same, with a current version | The comment history may be incomplete even after a bounded follow-up read. See [issue #42](https://github.com/luisdza/recheck-ignores/issues/42). | Lock the conversation on closed Dependabot pull requests. |
| `assumption_unverifiable` with `not a known assumption (known: ...)` | The name is misspelt, or it is a shared assumption the file does not define. | Use a name from the list the message gives, or define it in `.github/recheck-assumptions.json`. |
| `assumption_unverifiable` with `defined wrongly in .github/recheck-assumptions.json: ...` | The definition breaks a rule, such as a missing `expires`. The message says which. | Correct the definition. The rules are in [Shared assumptions](@/assumptions.md#shared-assumptions). |
| `evidence_unavailable` with `... could not be read (...)` | The source the assumption needs was unavailable in this run. | Fix that source, as in the report table above. |
| `evidence_stale` with `... is N days old; evidence older than 7 days is not trusted` | The evidence is older than `evidence-days`. In a saved pull, it is judged as of the day it is checked. On a live run, this happens when GitHub returns an SBOM created that long ago. | Run again on live data, not a saved pull. **Not verified:** what makes GitHub return an old SBOM. |

## An issue does not do what you expect

| What you see | Cause | Fix |
|---|---|---|
| An issue did not close, though its alert was fixed | Its source was unavailable in that run. recheck never closes an issue it could not check. | Read the run's coverage table, and fix the source. The issue closes on the next run that reads it. |
| An issue did not close, and its source was read | The decision is still flagged for another reason. | Read the issue's **Why review?** section, or the report's **Needs another look** list. |
| A comment on every issue, every day | The caller runs a version from before 2026-12-21, which commented whenever a day count changed. | Move the pin: see [Pin the action and keep it current](@/guides.md#pin-the-action-and-keep-it-current). |
| An issue closed with `Duplicate of #N. Closing.` | Two runs overlapped and each opened an issue for the same decision. recheck keeps the oldest. | Nothing is lost. Keep the example's `concurrency:` block so runs do not overlap. |
| A held-back update is still flagged after `recheck: removed` | A condition for retiring it is not met. | Read the note in brackets after the decision's reason, and see [Retiring a removed dependency](@/decisions-and-triggers.md#retiring-a-removed-dependency). |
| A held-back update has no issue, though someone commented `@dependabot ignore` | The commenter may have private membership and the command may not be close enough in time to the Dependabot closure. See [issue #41](https://github.com/luisdza/recheck-ignores/issues/41). | Close such pull requests by hand, with a comment saying why, instead of with `@dependabot ignore`. |

## The action does not run the version you expect

| What you see | Cause | Fix |
|---|---|---|
| `gh actions-lock` says `✓ All N workflows valid`, but the old behaviour continues | Without `--relock`, it only checks that each action has an entry. It does not move a pin when a tag moves. | Run `gh actions-lock --relock .github/workflows/security-recheck.yml`, and merge the change. |
| A fix listed in the changelog is not in the run | The caller pins an earlier version or commit. | Compare the version in the workflow's `uses:` line, and the commit in `actions.lock`, with the release the [changelog](https://github.com/luisdza/recheck-ignores/blob/main/CHANGELOG.md) lists the fix under. Merge Dependabot's pull request for it, or change the version yourself. |
| A workflow that pins the action to `v1` fails with "unable to resolve action" | The moving `v1` tag was removed after v1.2.0. | Change the `uses:` line to the newest version, such as `@v1.2.0`, and relock if you use `actions.lock`. See [decision 13](@/design/13-exact-version-tags.md). |

## Check your understanding

1. A run's coverage table shows code scanning as unavailable, and an issue for a code scanning
   decision stayed open. Is that a fault?

    <details><summary>Answer</summary>

    No. recheck never closes an issue whose source it could not read in that run. See
    [An issue does not do what you expect](#an-issue-does-not-do-what-you-expect).

    </details>

2. A workflow in a public repository checks a private repository, and stops with
   `Refusing to report on private repository ...`. What is the fix?

    <details><summary>Answer</summary>

    Run the workflow in a private repository. The report goes to the job summary and the log,
    which anyone can read in a public repository. See
    [The run stops with an error](#the-run-stops-with-an-error).

    </details>

## Related pages

- [How-to guides](@/guides.md).
- [Limits and open questions](@/limits.md).
- [Security model](@/security.md).
