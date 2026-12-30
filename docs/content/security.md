+++
title = "Security model"
weight = 24

[extra]
group = "How it works"
+++

## On this page

- The two tokens, and what each one needs.
- The guards at each boundary the data crosses, and what each one protects.
- Whose comments are trusted, and why.
- What an attacker could and could not do.
- The security findings so far, and which were fixed or accepted.

## Before you read

- [Architecture](@/architecture.md), for the order of a run.
- [The issue lifecycle](@/issue-lifecycle.md), for the issue marker.

## Summary

recheck reads security findings, which can be private, and writes them to a log, a job summary and
issues, which can be public. It requires verified same-repository publication in GitHub Actions,
and refuses when it cannot tell. Text from GitHub, such as a comment, is escaped before it enters an
issue, so it cannot mention people, add links or forge recheck's markers. Only comments from trusted
people can supply a decision's rationale. A possible closure command can also flag a pull request
for review when the timing suggests Dependabot acted on it. Incomplete comment history cannot
establish that a reason is absent.

## Tokens

| Token | Input | Used for | Needs |
|---|---|---|---|
| [Read token](@/glossary.md#read-token) | `read-token` | Reading the security data | Read access to Metadata, Contents, Pull requests, Dependabot alerts, Code scanning alerts and Secret scanning alerts |
| [Issues token](@/glossary.md#issues-token) | `issues-token` | Opening, editing and closing issues | Write access to Issues in the [issues repository](@/glossary.md#issues-repository) |

- **Both default to the run's own token.** With the example workflow's permissions, it reads the
  repository's Dependabot alerts and pull requests, code scanning alerts and SBOM. GitHub does not
  let it read secret scanning alerts.
- **The split setup:** a fine-grained personal access token as `read-token`, for secret scanning
  alerts or for another repository, and the run's own token as `issues-token`.
- **Visibility checks** ask with the read token first and then with the issues token, because the
  two may be scoped to different repositories.
- **No token is stored.** `gh` reads it from the environment.

## The boundaries, and the guard on each

### Where the data goes, and what guards each step

This diagram shows each boundary the data crosses, and the guard on it.

```mermaid
flowchart LR
  github([GitHub security data])
  run[recheck run]
  log>Log and job summary]
  issues[(Issues repository)]
  github -- "secret values removed" --> run
  run -- "publication guard" --> log
  run -- "destination guard, escaping, marker check" --> issues
```

The same information as a list:

1. Data read from GitHub enters the run with every secret's value removed.
2. The publication guard runs before anything about the findings is written to the log or the job
   summary.
3. Before issues are written, the destination guard checks visibility; text is escaped; and only
   issues with a valid marker are treated as recheck's own.

### Every guard

| Guard | Protects | What it does | In the code |
|---|---|---|---|
| Secret values removed | Every output | Drops the `secret` field from each secret scanning alert as soon as it is read. Saved pulls never contain it. | `pull` in `recheck/github_pull.py` |
| Publication guard | The log and job summary | In GitHub Actions, verifies source and workflow repository identity and visibility. Replay and exports are local-only. It runs before anything about the findings is printed. | `publication_error` in `recheck/recheck.py` |
| Destination guard | The issues | Requires the same verified source and destination repository. | `check_issue_destination` in `recheck/github_pull.py` |
| Escaping | The issues | Escapes text from GitHub before it enters an issue. See [Untrusted text](#untrusted-text). | `safe_markdown` in `recheck/issues.py` |
| Marker check | The issues | Checks REST creator ID, repository ID, management record, body integrity and marker/title agreement. Ambiguous issues are left alone. | `valid_issue_marker` in `recheck/issues.py` |
| Comment trust | Reasons and directives | Uses only comments from trusted people. See [Whose comments are trusted](#whose-comments-are-trusted). | `_is_trusted_human` and `_rationale` in `recheck/analyse.py` |
| Unread sources | The issues | Never closes an issue whose source could not be read, so a lost permission closes nothing. | `sync` in `recheck/issues.py` |
| No shell | The runner | Passes inputs through the environment, and runs `gh` with an argument list, never a shell string. | `action.yml`, `gh` and `run_gh` |

> **Warning:** A saved pull (`--save`) holds a repository's security findings, without secret
> values. Keep it private.

### Why the publication guard refuses when it cannot tell

A workflow run's log and job summary can be read by anyone who can see the workflow's repository.
If recheck cannot tell whether that repository is private, a refusal costs one failed run, and a
wrong guess could publish a private repository's findings. Repository identity comes from GitHub metadata and the workflow repository ID. Two private repositories may have different readers.

The read and issues inputs may resolve to the same workflow token in one composite action. Separate token inputs do not provide process isolation. The async SBOM generation endpoint requires Contents read; temporary report downloads receive no GitHub token. Report-only generates a dependency graph report and performs no issue, label or alert mutation.

## Untrusted text

Comments, dismissal reasons and package names come from people recheck does not control. Before such
text enters an issue, `safe_markdown`:

- replaces line breaks with spaces, removes null characters, and keeps at most 4,000 characters;
- escapes the characters Markdown uses for formatting: `` \ ` * _ # ~ [ ] ``;
- adds an invisible character after each `@`, so no one is mentioned or notified;
- replaces `<` and `>` with `&lt;` and `&gt;`.

The last three matter most:

- **`<`:** without it, a comment could contain `<!-- recheck: ... -->` and forge a marker, or add
  HTML.
- **`@`:** without it, a comment could mention a person or a team, and notify them.
- **`[`:** without it, a comment could add a link or an image, which would load from another site.

## Whose comments are trusted

A comment counts as a decision's reason, a `@dependabot` directive or a `recheck: removed` statement
only if:

1. its author is not a bot; and
2. GitHub reports their association with the repository as `OWNER`, `MEMBER` or `COLLABORATOR`.

There are two exceptions, and one limit:

- **The person who closed the pull request:** their own comments count as the reason, whatever
  association GitHub reports. GitHub only lets people with triage access close a pull request, so
  the closer is trusted. This matters because a member whose organisation membership is private
  shows as `CONTRIBUTOR` or `NONE` to the workflow's token. The design decision is
  [the closer's own reason is trusted](@/design/08-closer-reason-trusted.md).
- **Possible Dependabot closure commands:** a non-bot ignore or close command within an hour before
  a Dependabot closure can flag a held-back update for review. Timing does not prove the author had
  write access, so their untrusted rationale is excluded.
- **Only the decider's words** become the reason. A trusted comment by someone else does not. A
  closer whose account was deleted is never matched against other logins.

Saved pulls from before GitHub's association was recorded fall back to trusting only the closer.

## What an attacker could and could not do

| An attacker tries to | Can they? | Why |
|---|---|---|
| Forge an issue that recheck treats as its own | No, without triage access | It needs the `security-recheck` label, which only people with triage access can add, and a marker that matches its title |
| Forge a marker inside a real issue's text | No | `<` is escaped in every piece of text from GitHub |
| Inject their own words as a decision's reason | No | Only the decider's own comments are used |
| Notify people through an issue | No | `@` is escaped |
| Hide a flagged decision by closing or editing its issue | No | The next run finds no open issue for the decision, and opens a new one |
| Hold back an update silently, as an organisation member with no write access | Partly | A `MEMBER` comment `@dependabot ignore` counts as trusted, so recheck reports it as a decision. Dependabot itself requires write access. Accepted: it can only add a decision, never hide one |
| Make a recorded reason disappear by commenting on a closed pull request | Possible if retrieval remains incomplete | See [Gaps not yet fixed](#gaps-not-yet-fixed) |

## Gaps not yet fixed

Two previously reported gaps have been mitigated. When a non-bot ignore or close command precedes a Dependabot closure by at most one hour, recheck reports a possible held-back decision. Timing is only a review signal; it does not grant trust to the author's rationale. If comments are incomplete after a bounded follow-up read, recheck does not assert `no_reason` merely because the comment was not fetched. See the [limits page](@/limits.md#not-built).

## Findings so far

| Finding | Outcome |
|---|---|
| A recorded reason could come from any commenter, not the decider | Fixed in pull request #2: only the decider's trusted comments are used |
| A deleted closer could be matched to other logins | Fixed in pull request #2 |
| A private repository's findings could be printed in a public workflow run's log | Fixed in pull request #4: the publication guard |
| The destination guard asked only with the read token | Fixed in pull request #4: it also asks with the issues token |
| The closer's reason was dropped when their organisation membership was private | Fixed in pull request #5: the closer exception |
| `MEMBER` and `COLLABORATOR` are trusted, though Dependabot requires write access | Accepted, with the reason above |
| A private member's `@dependabot ignore` is invisible | Mitigated: [issue #41](https://github.com/luisdza/recheck-ignores/issues/41). See [Gaps not yet fixed](#gaps-not-yet-fixed) |
| Comments can push the reason out of view | Mitigated: [issue #42](https://github.com/luisdza/recheck-ignores/issues/42). See [Gaps not yet fixed](#gaps-not-yet-fixed) |
| The documentation site served raw repository files, such as `recheck/analyse.py` | Fixed in pull request #39: the site is published from a workflow. It takes effect on the first deploy |
| The documentation site loaded Mermaid from another site | Fixed in pull request #39: a copy is served from the site |
| A pull request's code runs during the documentation build | Accepted: the build has a read-only token and no secrets, and uploads nothing for pull requests |

## Check your understanding

1. The issues token can read the issues repository, but the read token cannot. What happens when
   issues are about to be written?

    <details><summary>Answer</summary>

    The destination guard asks with the read token, gets no answer, and asks again with the issues
    token. With that answer, it continues, unless the source is private and the issues repository
    public. See [Tokens](#tokens) and
    [`test_the_issue_destination_is_checked_with_the_issues_token_too`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_pull.py).

    </details>

2. A comment on a closed Dependabot pull request contains `<!-- recheck: owner/site dependabot-alert-9 -->`.
   Could it make recheck adopt a different issue?

    <details><summary>Answer</summary>

    No. If the comment's text reaches an issue, `<` becomes `&lt;`, so it is not a marker. See
    [Untrusted text](#untrusted-text) and
    [`test_untrusted_comment_text_is_sanitized`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

3. A public repository's workflow is set to recheck a private repository. What does the run do?

    <details><summary>Answer</summary>

    It stops before printing anything about the findings, with
    `Refusing cross-repository workflow publication`. See
    [Every guard](#every-guard) and
    [`test_a_private_repository_is_never_reported_in_a_public_workflow_run`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

4. Why does the closer's own comment count even when GitHub reports them as `NONE`?

    <details><summary>Answer</summary>

    Closing a pull request needs triage access, so the closer is trusted. A private organisation
    member shows as `NONE` or `CONTRIBUTOR` to the workflow's token. See
    [Whose comments are trusted](#whose-comments-are-trusted) and
    [`test_the_closers_reason_counts_when_their_org_membership_is_private`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

## Related pages

- [The issue lifecycle](@/issue-lifecycle.md), for the marker and the labels.
- [Limits and open questions](@/limits.md), for the gaps not yet fixed.
- [Design decisions](@/design/_index.md), for why the guards work as they do.
