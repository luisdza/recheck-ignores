+++
title = "The issue lifecycle"
weight = 23

[extra]
group = "How it works"
+++

## On this page

- When recheck opens, edits, comments on and closes an issue.
- What counts as [news](@/glossary.md#news), which is the only change that posts a comment.
- The [history](@/glossary.md#history) lines at the end of each issue.
- The labels, the [issue marker](@/glossary.md#issue-marker), and renamed triggers.

## Before you read

- [Decisions and triggers](@/decisions-and-triggers.md), for what makes a decision flagged.

## Summary

recheck keeps one open issue for each flagged decision. A change that is news, such as a new
trigger, posts a comment, which notifies the people subscribed to the issue. A change that is not
news, such as an age growing by a day, leaves the issue unchanged. An issue closes only on positive resolution evidence. Insufficient evidence leaves the review open.

## What happens to an issue on each run

### An issue's life

This diagram shows every way an issue can change.

```mermaid
stateDiagram-v2
  [*] --> Open: a decision is flagged
  Open --> Open: details drift (no write)
  Open --> Open: news (comment, then edit, and a history line)
  Open --> Closed: positive resolution evidence
  Open --> Closed: identical trusted duplicate
  Closed --> [*]
```

The same information as a list:

1. An issue opens when a decision is flagged and has no open issue.
2. When only details drift, such as ages and EPSS scores, the report updates without an issue write.
3. When there is news, recheck comments, then edits the issue, and adds a history line.
4. The issue closes, with a comment, when positive resolution evidence is established.
5. A duplicate of an older issue for the same decision is closed, with a comment.

### Each action, and who is notified

| Action | When | Comment posted? |
|---|---|---|
| Open | A flagged decision has no open issue | No, but opening an issue notifies watchers of the repository |
| Edit | Reconciliation metadata, cohort, title or labels require an update | No |
| Comment, then edit | The change is news | Yes: `The review details changed.`, followed by the new body |
| Close | Positive disposition for the exact alert cohort or decision | Yes, with the specific reason |
| Close as a duplicate | An older trusted issue has an identical reconciliation record | Yes: `Duplicate of #N. Closing.` |
| Leave alone | Evidence is incomplete, ownership ambiguous, or the write budget is exhausted | No |

An issue's decision stops being flagged when it is fixed, when it is decided again recently, or
when it is no longer a decision at all. One more case: with the `untriaged` input set to anything
but `true`, untriaged decisions are left out. Existing reviews remain unresolved.

## What counts as news

A change is news when the issue's title changes, or when its fingerprint changes.

- **The title** is the decision's ID, its subject, and its trigger names, such as
  `[dependabot-alert-1] lodash (CVE-2026-0001, high): assumption_contradicted`.
- **The [fingerprint](@/glossary.md#fingerprint)** is a 16-character hash of the subject, the
  link, who decided and on which day, the reason, and each trigger with its explanation. It is
  stored in the body as `<!-- recheck-state: 7c6ba591081a2426 -->`.
- **What the fingerprint leaves out:** numbers of days, such as `open 21 days`, and EPSS scores,
  such as `EPSS 43%`. These change from run to run without anything having happened.
- **An issue from before fingerprints** has none, and is judged by its title alone.

The comment is posted before the edit. The edit stores the new fingerprint, so if the comment
fails, the next run still sees the news and tries again. The design decision is
[silent edits for drift, comments for news](@/design/03-silent-edits-comments-for-news.md).

## History lines

Each issue ends with a History section: one dated line each time there was news.

```text
### History

- 2026-06-03: `contradicted`, triggered by `assumption_contradicted` (opened)
- 2026-06-20: `contradicted`, triggered by `assumption_contradicted`, `review_due` (new `review_due`)
```

- **A line has** the date, the decision's state, its trigger names, and what changed in brackets.
- **What changed** is listed in the brackets: `was` and the old state, when the state changed;
  `new` and each new trigger; `cleared` and each trigger that went away; or `details changed`,
  when only an explanation changed. For example: `` (was `unknown`; new `review_due`) ``.
- **The first line** says `opened`. An issue from before history lines starts with
  `history starts` on its first news.
- **A day passing adds nothing,** because it is not news.
- **Only the newest 20 lines** are kept, so a long-lived issue's body stays small.
- **Only lines recheck wrote are kept.** An altered managed body fails the integrity check. The issue remains open and is reported as ambiguous.

## Labels

| Label | On | Meaning |
|---|---|---|
| `security-recheck` | Every issue recheck opens | A security decision whose reason may no longer hold |
| `recheck: risk accepted` | Issues for decisions someone made | Someone decided not to fix this; its reason is being rechecked |
| `recheck: untriaged` | Issues for decisions nobody made | Left open: nobody has decided about it yet |

recheck creates only missing labels when flagged decisions exist. The kind labels start with `recheck:` so that recheck never overwrites a label the
repository already uses for something else. The design decision is
[namespaced labels and a trigger alias](@/design/09-namespaced-labels-and-alias.md).

## How recheck recognises its own issues

recheck only reads open issues that have the `security-recheck` label. Of those, it treats an issue
as its own only when creator identity, repository identity and the reconciliation record are valid, in addition to these marker checks:

1. The body has a marker naming this repository and a decision ID, such as
   `<!-- recheck: owner/site dependabot-alert-1 -->`.
2. The title starts with that same ID in brackets, such as `[dependabot-alert-1] `.

New records store the repository and writer IDs, alert cohort, observation time and body checksum. Legacy GitHub Actions bot issues can be migrated only in the same repository when the live flagged decision reproduces the existing fingerprint. Ambiguous authors, altered records and stale writes are reported and left alone. A 40-unit mutation budget bounds each run. Use the example concurrency group; simultaneous APIs are not atomic. The [security model](@/security.md) explains why.

## Renamed triggers

When a trigger is renamed, open issues still carry the old name in their title. recheck keeps a
table of old names, so that:

- the issue is retitled with the new name by a silent edit, without a comment;
- its fingerprint is calculated with the old name, so it still matches;
- its history lines with the old name still match.

The only rename so far is `likely_exploited` to `elevated_exploitation_probability`.

## Check your understanding

1. A day passes, and nothing else changes. What happens to the issue?

    <details><summary>Answer</summary>

    It is left unchanged. Current ages are visible in the report. No history line is
    added. See [What counts as news](#what-counts-as-news) and
    [`test_a_day_passing_refreshes_issues_without_commenting`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

2. Someone edits an issue's History section and adds a note. What happens on the next run?

    <details><summary>Answer</summary>

    Their note is dropped by a silent edit, because only lines in recheck's exact format are kept.
    See [History lines](#history-lines) and
    [`test_only_lines_recheck_wrote_are_kept_and_only_the_newest`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

3. The read token loses access to Dependabot alerts. What happens to the open issue for
   `dependabot-alert-2`?

    <details><summary>Answer</summary>

    Nothing. Its source could not be read, so it is neither edited nor closed. See
    [Each action, and who is notified](#each-action-and-who-is-notified) and
    [`test_never_closes_an_issue_whose_source_could_not_be_read`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

4. Two runs overlapped and opened issues #7 and #9 for the same decision. What happens next run?

    <details><summary>Answer</summary>

    #9 is closed with `Duplicate of #7. Closing.`, and #7 is kept, because the oldest is kept. See
    [Each action, and who is notified](#each-action-and-who-is-notified) and
    [`test_duplicate_issues_are_closed_and_the_oldest_kept`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

5. A decision gains a second trigger. Does anyone get a notification?

    <details><summary>Answer</summary>

    Yes. The title changes, which is news, so recheck posts a comment before editing. See
    [What counts as news](#what-counts-as-news) and
    [`test_news_still_comments_on_the_issue`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

## Related pages

- [Decisions and triggers](@/decisions-and-triggers.md), for what makes a decision flagged.
- [Security model](@/security.md), for the marker checks.
- [Worked examples](@/examples.md), for a full issue body.
