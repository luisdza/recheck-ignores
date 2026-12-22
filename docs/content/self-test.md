+++
title = "Test your understanding"
weight = 32

[extra]
group = "Thinking it through"
+++

## On this page

- Scenario questions, grouped by topic, with each answer hidden until opened.
- Questions with no single right answer, linked to the open questions.
- A table showing that every module and every trigger is covered.

## Before you read

- The pages under "How it works", from [Architecture](@/architecture.md) to the
  [security model](@/security.md).

## Summary

Each question describes a situation and asks what recheck does. Answer it before opening the
answer; a wrong answer points to a gap worth reading about. Every answer links to the section or
test that proves it. The last section asks questions that have no single right answer.

## Decisions and triggers

1. An alert was dismissed 100 days ago without a comment. Which triggers fire?

    <details><summary>Answer</summary>

    `no_reason` and `review_due`. See [no_reason](@/decisions-and-triggers.md#no-reason) and
    [`test_an_old_dismissal_without_a_comment_and_with_a_newer_advisory_is_flagged`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

2. A critical alert has been open for 10 days, and nobody has decided about it. Which trigger fires,
   and what kind of decision is it?

    <details><summary>Answer</summary>

    `past_due`, because the limit for critical is 7 days. It is untriaged. See
    [past_due](@/decisions-and-triggers.md#past-due) and
    [`test_open_alerts_are_grouped_per_package_and_flagged_past_their_severity_limit`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

3. An old dismissal on a package has `new_advisory`. You dismiss the newer advisory, with a reason.
   Does `new_advisory` clear on the old decision?

    <details><summary>Answer</summary>

    No. A dismissed advisory still counts. Fix the newer advisory, or decide the old one again. See
    [new_advisory](@/decisions-and-triggers.md#new-advisory).

    </details>

4. An auto-triage rule dismissed a high-severity alert for an npm runtime dependency. What does
   recheck report?

    <details><summary>Answer</summary>

    The `dependabot-auto-dismissed-npm-runtime` decision, with `auto_dismissed_severe`. See
    [auto_dismissed_severe](@/decisions-and-triggers.md#auto-dismissed-severe) and
    [`test_auto_dismissed_alerts_are_one_decision_per_rule_flagged_only_when_severe`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

5. carol, a member, comments only `@dependabot ignore this major version`, and Dependabot closes the
   pull request. Which triggers fire? Later she comments `@dependabot unignore *`. What then? And
   if she had written only `@dependabot unignore`?

    <details><summary>Answer</summary>

    First, `dependabot_ignored` and `no_reason`: the command is not a reason. After the unignore,
    the pull request is not a decision at all, because it was closed by Dependabot and no ignore
    is in force, so its issue closes. A bare `@dependabot unignore` is not a documented command, so
    it ends nothing and the issue stays open. See
    [dependabot_ignored](@/decisions-and-triggers.md#dependabot-ignored) and
    [`test_a_bare_unignore_is_not_a_command_and_ends_nothing`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

6. A held-back grouped pull request's title says `with 3 updates`, but its body has only two
   `Updates` lines. What happens?

    <details><summary>Answer</summary>

    It stays one decision, with `group_details_unavailable`, rather than being lost. See
    [group_details_unavailable](@/decisions-and-triggers.md#group-details-unavailable) and
    [`test_unparseable_or_incomplete_group_is_flagged_instead_of_lost`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

7. A secret alert was closed as `used_in_tests`, with a comment, and GitHub says the secret still
   works. Which trigger fires? Which fires for a secret alert that is open?

    <details><summary>Answer</summary>

    `secret_active` for the closed one; `secret_open` for every open one. See
    [secret_active](@/decisions-and-triggers.md#secret-active) and
    [`test_a_secret_closed_without_revoking_that_still_works_is_flagged`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

8. A package was held back at 6.0.0 with a reason. Dependabot then opens a pull request for 6.1.0.
   Which trigger fires, and what are the two ways to clear it?

    <details><summary>Answer</summary>

    `newer_version`. Close the new pull request with a reason, or merge it. See
    [Example 3](@/examples.md#example-3-a-held-back-major-version) and
    [`test_a_held_back_update_reopens_when_a_newer_version_is_proposed`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

9. A dismissed alert's EPSS score rises to 25%. You dismiss it again with a fresh reason. Is it
   still flagged?

    <details><summary>Answer</summary>

    Yes, with `elevated_exploitation_probability`, because it reads the current score. See
    [elevated_exploitation_probability](@/decisions-and-triggers.md#elevated-exploitation-probability)
    and [open question 5](@/limits.md#q5-should-a-seen-epss-score-be-acknowledgeable).

    </details>

10. A pull request for a major version is closed with a reason. Later, a lower version is merged.
    Does the hold end?

    <details><summary>Answer</summary>

    No. Only a version at or past the held one ends it. See
    [decision 7](@/design/07-hold-ends-on-proof.md) and
    [`test_a_lower_unparseable_version_merged_later_does_not_end_the_hold`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

## Assumptions and states

11. An alert is dismissed with `assumes: dev-only, no-fix`, and a fix is then published. What state
    is the decision in, which trigger fires, and does anyone get a notification?

    <details><summary>Answer</summary>

    `contradicted`, with `assumption_contradicted` for `no-fix`. If the decision had no issue, one
    opens, which notifies the repository's watchers. If it had one, its title gains the trigger,
    which is news, so recheck comments. See
    [Which state a decision is in](@/assumptions.md#which-state-a-decision-is-in) and
    [`test_a_published_fix_contradicts_no_fix`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

12. A dismissal says `assumes: proxy-blocks-it`, and the repository has no shared-assumptions file.
    What happens?

    <details><summary>Answer</summary>

    `assumption_unverifiable`, with `not a known assumption`, followed by the names it does know.
    See [What a shared assumption's result is](@/assumptions.md#what-a-shared-assumption-s-result-is)
    and
    [`test_an_unknown_or_inapplicable_assumption_is_reported`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

13. A decision names `not-installed`, and the dependency graph is turned off. Is it supported?

    <details><summary>Answer</summary>

    No: unknown, with `evidence_unavailable`. See
    [Evidence that is missing or old](@/assumptions.md#evidence-that-is-missing-or-old) and
    [`test_an_unreadable_sbom_makes_not_installed_unknown_never_supported`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

14. A pull saved 20 days ago is analysed today. Its decision names `no-fix`. What happens?

    <details><summary>Answer</summary>

    `evidence_stale`: the evidence is 20 days old when checked. See
    [decision 6](@/design/06-evidence-age-at-check-time.md) and
    [`test_evidence_older_than_the_limit_cannot_support_an_assumption`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

15. Three decisions name `waf-blocks-admin`, which expired yesterday. How many runs does it take to
    flag all three?

    <details><summary>Answer</summary>

    One. Each gets `review_due` in the same run. See
    [Example 2](@/examples.md#example-2-a-shared-control-expires) and
    [`test_one_expired_control_flags_every_decision_resting_on_it_in_one_run`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

## Issues

16. A day passes and nothing else changes. What happens to the issue?

    <details><summary>Answer</summary>

    It is edited, because its ages changed, and nobody is notified. See
    [What counts as news](@/issue-lifecycle.md#what-counts-as-news) and
    [`test_a_day_passing_refreshes_issues_without_commenting`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

17. Someone edits an issue's History section. What happens on the next run?

    <details><summary>Answer</summary>

    Their edit is dropped by a silent edit: only lines in recheck's exact format are kept. See
    [History lines](@/issue-lifecycle.md#history-lines) and
    [`test_only_lines_recheck_wrote_are_kept_and_only_the_newest`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

18. The read token loses access to Dependabot alerts. What happens to the open Dependabot issues?

    <details><summary>Answer</summary>

    Nothing: an issue whose source could not be read is left alone. See
    [Example 5](@/examples.md#example-5-a-source-that-cannot-be-read) and
    [`test_never_closes_an_issue_whose_source_could_not_be_read`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py).

    </details>

## The run and its security

19. The issues token can read the issues repository, but the read token cannot. What happens, and
    why?

    <details><summary>Answer</summary>

    The destination guard asks again with the issues token, and continues with its answer. The two
    tokens may be scoped to different repositories. See [Tokens](@/security.md#tokens) and
    [`test_the_issue_destination_is_checked_with_the_issues_token_too`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_pull.py).

    </details>

20. A public repository's workflow is set to recheck a private repository. What does the run print?

    <details><summary>Answer</summary>

    Nothing about the findings. It stops with `Refusing to report on private repository ...`. See
    [Every guard](@/security.md#every-guard) and
    [`test_a_private_repository_is_never_reported_in_a_public_workflow_run`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

21. A repository has 1,200 Dependabot pull requests, more than GitHub's search returns at once.
    Are they all read?

    <details><summary>Answer</summary>

    Yes. The search is split into date windows, each small enough to read in full. See
    [Known limits](@/limits.md#known-limits) and
    [`test_a_search_over_the_limit_is_read_in_date_windows`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_pull.py).

    </details>

## Test your thinking

These questions have no single right answer. Each links to an open question or a gap on the limits
page.

1. What would make a shared control's `supported` state misleading? See
   [open question 2](@/limits.md#q2-is-an-untested-control-supported).
2. A decision's assumptions have all been supported for a year. What could still be wrong with it,
   that a review after 90 days might catch? See
   [open question 1](@/limits.md#q1-age-based-review-of-supported-decisions).
3. If recheck stopped reporting alerts nobody has decided about, who would notice an old critical
   alert? See [open question 3](@/limits.md#q3-should-untriaged-alerts-be-left-out-by-default).
4. Dependabot closed a pull request right after a comment telling it to ignore the update. What
   does that prove about the commenter? See
   [gap 1](@/limits.md#gap-1-a-private-member-s-dependabot-ignore).
5. Which is worse for a security tool: a notification nobody needed, or a change nobody heard
   about? Where does recheck draw that line? See
   [decision 3](@/design/03-silent-edits-comments-for-news.md).

## Coverage

| Covers | Questions |
|---|---|
| `recheck/analyse.py` | 1 to 10 |
| `recheck/assumptions.py` | 11 to 15 |
| `recheck/issues.py` | 16 to 18 |
| `recheck/github_pull.py` | 19, 21 |
| `recheck/recheck.py` | 20 |
| `review_due` | 1, 15 |
| `no_reason` | 1, 5 |
| `past_due` | 2 |
| `new_advisory` | 3 |
| `auto_dismissed_severe` | 4 |
| `dependabot_ignored` | 5 |
| `group_details_unavailable` | 6 |
| `secret_active`, `secret_open` | 7 |
| `newer_version` | 8 |
| `elevated_exploitation_probability` | 9 |
| `assumption_contradicted` | 11 |
| `assumption_unverifiable` | 12 |
| `evidence_unavailable` | 13 |
| `evidence_stale` | 14 |

## Check your understanding

The questions above are this page's questions.

## Related pages

- [Worked examples](@/examples.md).
- [Limits and open questions](@/limits.md).
