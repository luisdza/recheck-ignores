+++
title = "How it is tested"
weight = 25

[extra]
group = "How it works"
+++

## On this page

- What each test file covers, and the sample pull the tests share.
- How to run the tests and every check locally, as CI does.
- The CI workflows, and what each one protects.
- A map from each behaviour to the test that proves it, with the gaps shown.

## Before you read

- [Architecture](@/architecture.md), for the modules the tests cover.
- [Decisions and triggers](@/decisions-and-triggers.md) and
  [Assumptions and states](@/assumptions.md), for the behaviours in the map.

## Summary

The tests run the real analysis and issue sync on a small fictional pull, with the GitHub CLI
replaced by a fake, so they need no network and no token. Five CI workflows run on every pull
request: the tests, the linters, a real run of the action, the docs checks, and CodeQL. The map at
the end names the test that proves each behaviour. Two triggers have no test, and the map says so.

## The tests

There are 100 test functions in four files. pytest counts 111 tests, because some functions run
once for each of several inputs. Each function's name states the behaviour it proves, such as
`test_a_90_day_exception_is_invalidated_on_day_two`.

| File | Tests | What it covers |
|---|---|---|
| `tests/test_analyse.py` | 40 | Finding decisions, the triggers, held-back updates, the report, and the publication guard |
| `tests/test_assumptions.py` | 25 | Named assumptions, shared assumptions, evidence that is missing or old, and states |
| `tests/test_issues.py` | 28 | Opening, editing, commenting on and closing issues; history; labels; sanitising text |
| `tests/test_pull.py` | 7 | Reading from GitHub: paging, search windows, errors, and the destination guard |

**The sample pull.** `tests/sample.py` holds one pull of the fictional repository `owner/site`,
pulled on 2026-06-01, shaped like GitHub's responses. Most tests take a fresh copy with `data()`,
change one thing, and check the result. Its people are alice, bob and carol, the names these docs
use. The [worked examples](@/examples.md) start from the same pull.

**The fake GitHub CLI.** The issue tests pass a fake `gh` to `issues.sync`. It records each call,
and answers `gh issue list` with the issues the test gives it. A test then checks the calls, such
as that a day passing edits an issue and posts no comment.

## Running every check locally

Each command below runs from the top folder of the repository, and matches a step in CI.

1. Install the tests' and linters' pinned versions: `pip install -r requirements-lint.txt`.
   Expected result: pytest, ruff, mypy, actionlint, shellcheck and zizmor are installed.
2. Run the tests: `pytest -q`. Expected result: `111 passed`.
3. Run ruff: `ruff check . && ruff format --check .`. Expected result: `All checks passed!`, and
   every file already formatted.
4. Run mypy: `mypy`. Expected result: `Success: no issues found`.
5. Check the workflows: `actionlint .github/workflows/*.yml examples/*.yml`, then
   `zizmor --persona=auditor . examples/*.yml`. Expected result: no output from actionlint, and
   `No findings to report` from zizmor.
6. Check the docs against the code: `python docs/check/check_docs.py`. Expected result:
   `The docs match the code.`
7. Check the diagrams: `node docs/check/mermaid.mjs`. Expected result: `14 of 14 diagrams parse`,
   or the current count.
8. Build the site: `zola --root docs build`. Expected result: `Done`, with no broken links.

Pylint is not run by CI. `pyproject.toml` configures it only so that an editor's Pylint agrees with
ruff and mypy.

## The CI workflows

### What runs, and when

This diagram shows the workflows that run on a pull request and on a push to `main`.

```mermaid
flowchart TD
  pr([A pull request])
  main([A push to main])
  tests[Tests: pytest on Python 3.10 and 3.15]
  lint[Lint: ruff, mypy, actionlint, zizmor]
  action[Action: run recheck on this repository, report only]
  docs[Docs: check the docs, then build the site]
  codeql[CodeQL: code scanning]
  deploy>Publish the site to GitHub Pages]
  pr --> tests & lint & action & docs & codeql
  main --> tests & lint & action & docs & codeql
  docs -- main only --> deploy
```

The same information as a list:

1. A pull request, and a push to `main`, each start five workflows: Tests, Lint, Action, Docs and
   CodeQL.
2. Only on `main`, the Docs workflow then publishes the site to GitHub Pages.

### What each workflow protects

| Workflow | What it runs | What it protects against |
|---|---|---|
| Tests | `pytest` on Python 3.10, the oldest supported, and 3.15 | A behaviour changing, on either end of the supported versions |
| Lint | ruff with every rule, ruff format, mypy in strict mode, actionlint with shellcheck, and zizmor | Unclear or unsafe code, type errors, and unsafe workflows |
| Action | The action itself, from this commit, against this repository, report only | A broken `action.yml` reaching callers |
| Docs | `check_docs.py`, `mermaid.mjs`, then `zola build` | Docs that no longer match the code, a diagram that will not draw, and a broken link |
| CodeQL | GitHub's code scanning, for Python and the workflows | Known kinds of security fault |

CodeQL runs through GitHub's default setup, so it has no workflow file in the repository.

### What the docs checks catch

`docs/check/check_docs.py` fails the docs build when:

- a trigger the code can raise has no entry on the [triggers page](@/decisions-and-triggers.md#every-trigger)
  or in the README, or either names a trigger the code no longer has;
- a built-in assumption is missing from the [assumptions page](@/assumptions.md#the-built-in-assumptions)
  or the README, or either names one the code does not have;
- an input in `action.yml` is missing from the [inputs table](@/guides.md#inputs) or the README, or
  either names one `action.yml` does not have;
- a test named anywhere in these docs does not exist;
- a generated block on the [worked examples](@/examples.md) page differs from what the code
  produces now.

`docs/check/mermaid.mjs` parses every diagram with the same copy of Mermaid the site serves. It
needs Node, and nothing to install.

## Behaviour-to-test map

Each row names the test that fails if the behaviour breaks. For the triggers, this was checked by
renaming each trigger in a copy of the code and running the tests: a test failed for every trigger
except the two marked **No test**.

### Triggers

| Trigger | Test |
|---|---|
| `review_due` | `test_an_old_dismissal_without_a_comment_and_with_a_newer_advisory_is_flagged`, `test_the_review_window_is_configurable` |
| `no_reason` | `test_an_old_dismissal_without_a_comment_and_with_a_newer_advisory_is_flagged` |
| `new_advisory` | `test_an_old_dismissal_without_a_comment_and_with_a_newer_advisory_is_flagged` |
| `elevated_exploitation_probability` | `test_open_alerts_are_grouped_per_package_and_flagged_past_their_severity_limit` |
| `past_due` | `test_open_alerts_are_grouped_per_package_and_flagged_past_their_severity_limit` |
| `auto_dismissed_severe` | `test_auto_dismissed_alerts_are_one_decision_per_rule_flagged_only_when_severe` |
| `dependabot_ignored` | **No test.** `test_unignoring_one_grouped_dependency_keeps_the_others_ignored` tests reading the command, but no test checks that the trigger is raised. |
| `group_details_unavailable` | `test_unparseable_or_incomplete_group_is_flagged_instead_of_lost` |
| `newer_version` | `test_a_held_back_update_reopens_when_a_newer_version_is_proposed` |
| `secret_open` | **No test.** The sample pull has no open secret scanning alert. |
| `secret_active` | `test_a_secret_closed_without_revoking_that_still_works_is_flagged` |
| `assumption_contradicted` | `test_a_90_day_exception_is_invalidated_on_day_two` |
| `assumption_unverifiable` | `test_an_unknown_or_inapplicable_assumption_is_reported` |
| `evidence_unavailable` | `test_an_unreadable_sbom_makes_not_installed_unknown_never_supported` |
| `evidence_stale` | `test_evidence_older_than_the_limit_cannot_support_an_assumption` |

### Assumptions and states

| Behaviour | Test |
|---|---|
| `assumes:` is read from anywhere in the reason | `test_assumptions_are_read_from_anywhere_in_the_reason` |
| `dev-only` | `test_a_development_scoped_alert_supports_dev_only`, `test_dev_only_on_a_held_back_update_is_judged_by_dependabots_title` |
| `not-installed` | `test_an_installed_package_contradicts_not_installed` |
| `no-fix` | `test_a_published_fix_contradicts_no_fix` |
| `low-exploitation` | `test_low_exploitation_is_tested_against_the_epss_threshold` |
| `secret-inactive` | `test_a_secret_that_still_works_contradicts_secret_inactive` |
| A shared assumption holds as recorded until it expires | `test_a_shared_assumption_holds_as_recorded_until_it_expires` |
| An expired shared assumption flags every decision on it in one run | `test_one_expired_control_flags_every_decision_resting_on_it_in_one_run` |
| Each wrong definition says what is wrong | `test_each_wrong_definition_says_what_is_wrong` |
| A file that will not parse gives the line | `test_a_file_that_will_not_parse_names_the_line` |
| An unreadable file never supports an assumption | `test_an_unreadable_file_makes_its_assumptions_unknown_never_supported` |
| The shared-assumptions file is optional | `test_the_shared_assumptions_file_is_optional` |
| A decision that names no assumption is `unknown` | `test_a_decision_without_assumptions_is_unknown_and_unchanged` |
| `contradicted` outranks `unknown`, which outranks `review_due` | `test_contradicted_outranks_unknown_which_outranks_review_due` |

### Decisions

| Behaviour | Test |
|---|---|
| Every decision is found, and nothing else | `test_finds_every_decision_and_only_decisions` |
| Open alerts are one decision per package | `test_open_alerts_are_grouped_per_package_and_flagged_past_their_severity_limit` |
| A superseded, merged or hand-upgraded update is not held back | `test_held_back_updates_that_were_superseded_merged_or_upgraded_by_hand_are_not_decisions` |
| A hold ends only on proof | `test_a_lower_unparseable_version_merged_later_does_not_end_the_hold`, `test_a_later_merged_commit_sha_does_not_end_the_hold_unless_proven` |
| The closer's reason counts when their membership is private | `test_the_closers_reason_counts_when_their_org_membership_is_private` |
| A reason never comes from an untrusted commenter | `test_a_deleted_closers_reason_is_never_taken_from_an_untrusted_commenter` |
| Untriaged alerts can be left out | `test_untriaged_alerts_can_be_left_out` |
| A source that could not be read is skipped | `test_an_unavailable_source_is_skipped` |
| Settings out of range are rejected | `test_invalid_policy_values_are_rejected` |

### Issues

| Behaviour | Test |
|---|---|
| One issue per flagged decision | `test_opens_one_issue_per_flagged_decision` |
| A day passing edits the issue, and posts no comment | `test_a_day_passing_refreshes_issues_without_commenting` |
| News posts a comment | `test_news_still_comments_on_the_issue` |
| The comment is posted before the fingerprint is saved | `test_news_is_posted_before_the_fingerprint_is_saved` |
| An issue closes once nothing is flagged | `test_closes_an_issue_once_nothing_is_flagged` |
| An issue is never closed when its source could not be read | `test_never_closes_an_issue_whose_source_could_not_be_read` |
| Duplicates are closed, and the oldest kept | `test_duplicate_issues_are_closed_and_the_oldest_kept` |
| A forged marker is not trusted | `test_does_not_trust_a_forged_marker_for_a_different_title` |
| Issues about another repository are left alone | `test_ignores_issues_about_another_repository` |
| Text from comments is made safe | `test_untrusted_comment_text_is_sanitized` |
| History: a line for each change of news; only recheck's lines, newest kept | `test_news_adds_a_history_line_saying_what_changed`, `test_only_lines_recheck_wrote_are_kept_and_only_the_newest` |
| Each issue carries its kind's label | `test_an_issue_gets_its_kind_label_once_and_loses_a_stale_one` |
| A renamed trigger retitles old issues without a comment | `test_a_renamed_trigger_retitles_old_issues_without_commenting` |

### Reading from GitHub, and the guards

| Behaviour | Test |
|---|---|
| A private repository is never reported in a public workflow run | `test_a_private_repository_is_never_reported_in_a_public_workflow_run` |
| Private findings never go to a public issues repository | `test_private_source_cannot_be_sent_to_public_issue_repo` |
| The destination is checked with the issues token too | `test_the_issue_destination_is_checked_with_the_issues_token_too` |
| A search over 1,000 results is read in date windows | `test_a_search_over_the_limit_is_read_in_date_windows` |
| A search error makes the source unavailable | `test_a_graphql_error_makes_the_search_unavailable` |
| The report warns when coverage is incomplete | `test_report_warns_when_coverage_is_partial_or_absent` |

### Not covered by a test

- **`dependabot_ignored` and `secret_open`:** no test checks that either trigger is raised.
- **Example 3's two resolutions** on the [worked examples](@/examples.md) page: no test covers
  them, but the docs build checks their generated output on every pull request.
- **The two known gaps**, [issue #41](https://github.com/luisdza/recheck-ignores/issues/41) and
  [issue #42](https://github.com/luisdza/recheck-ignores/issues/42): they are faults, not
  behaviours, so a test will come with each fix.

## Check your understanding

1. You rename `secret_open` to `secret_unrevoked` in `recheck/analyse.py`, and run `pytest`. What
   happens? What happens in the docs build?

    <details><summary>Answer</summary>

    Every test passes, because no test checks `secret_open`. The docs build fails: the code now
    raises `secret_unrevoked`, which has no entry on the triggers page or in the README, and both
    still name `secret_open`. See [What the docs checks catch](#what-the-docs-checks-catch).

    </details>

2. Why do the issue tests need no token and no network?

    <details><summary>Answer</summary>

    They pass a fake `gh` that records the calls and answers `gh issue list` itself. See
    [The tests](#the-tests).

    </details>

3. A test function that this page names is renamed. Which check fails?

    <details><summary>Answer</summary>

    The docs build: `check_docs.py` fails when a test named anywhere in these docs does not
    exist. The tests themselves still pass. See
    [What the docs checks catch](#what-the-docs-checks-catch).

    </details>

## Related pages

- [Architecture](@/architecture.md).
- [Limits and open questions](@/limits.md).
- [Style guide](@/style.md), for how the docs are built and checked.
