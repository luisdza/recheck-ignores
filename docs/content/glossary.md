+++
title = "Glossary"
weight = 10

[extra]
group = ""
+++

## On this page

- Every term these docs use, in alphabetical order.
- For each term: a definition, an example, what it is not, and where it is in the code.
- Which of four similar words (decision, exception, dismissal, ignore) means what.

## Before you read

Nothing. Other pages link here the first time they use a term.

## Summary

Each term on this page means exactly one thing on every page of these docs. The examples come
from the sample data the tests use: the repository `owner/site`, and the people `alice`, `bob`
and `carol`. Four words that sound alike are kept apart: a **decision** is anything recheck
tracks, an **exception** is a decision someone made not to fix, a **dismissal** is GitHub's
action on an alert, and **ignore** means Dependabot's `@dependabot ignore` command.

## Four words that sound alike

| Word | Means | Used for |
|---|---|---|
| [Decision](#decision) | One item recheck tracks, whether someone decided or not | Everything recheck finds |
| [Exception](#exception) | A decision someone made not to fix something | Plain-language writing, such as the home page |
| [Dismissal](#dismissal) | GitHub's action of closing an alert without fixing it | One way an exception is made |
| [Ignore](#ignore) | Dependabot's `@dependabot ignore` command | One way an update is held back |

The project's name, `recheck-ignores`, and its tagline, "Ignored a vulnerability?", use "ignore"
in its everyday sense: any choice not to fix something. Everywhere else, "ignore" means only the
Dependabot command.

## Terms

### Assumption

Something a decision's reason depends on, named so that recheck can test it. A person names
assumptions in the comment they write when they dismiss an alert or close a pull request:
`assumes: dev-only, no-fix`. There are two kinds:

- a **built-in assumption**, which recheck tests against GitHub's data: `dev-only`,
  `not-installed`, `no-fix`, `low-exploitation` and `secret-inactive`
- a **shared assumption**, which a repository defines for itself in
  `.github/recheck-assumptions.json`, such as a compensating control; recheck cannot test it, so
  it holds until its expiry date

- **Example:** alice dismisses a lodash alert with "Only used by the test suite. assumes: dev-only".
- **Not to be confused with:** the [reason](#reason), which is the whole comment. An assumption is
  one named, testable part of it.
- **In the code:** `references`, `BUILTINS` and `load_shared` in `recheck/assumptions.py`.

### Authorization

Whether a person with the authority to accept a risk did so. recheck cannot observe it: GitHub
records who dismissed an alert, not whether they were allowed to. The
[evidence report](@/evidence-report.md) says `not_assessed` for every decision.

- **Example:** bob dismissed an alert. His login is a record; his authority to accept the risk is
  not something GitHub reports.
- **Not to be confused with:** the [actor](@/evidence-report.md#decision-fields), who recorded the
  disposition, or with the state `supported`, which says the claims held.
- **In the code:** `authorization` in `recheck/evidence.py`.

### Auto-dismissed

Describes alerts that a Dependabot auto-triage rule closed, rather than a person. recheck treats
all the auto-dismissed alerts with the same ecosystem and dependency scope as one decision,
because GitHub does not say which rule closed an alert.

- **Example:** `dependabot-auto-dismissed-npm-development`: one low-severity `debug` alert, closed
  by a rule for development-scoped npm alerts.
- **Not to be confused with:** a [dismissal](#dismissal) by a person.
- **In the code:** `auto_dismissed_dependabot_alerts` in `recheck/analyse.py`.

### Check

The result of testing one assumption for one decision: a status (supported, contradicted or
unknown), the evidence found, and the trigger it adds, if any.

- **Example:** `dev-only: supported, every observed alert for it is development-scoped`.
- **Not to be confused with:** a CI check on a pull request.
- **In the code:** `Check` and `check_one` in `recheck/assumptions.py`.

### Claim

A statement a reason makes, named after `assumes:`. It is tested against evidence, and the result
is a claim outcome such as `supported_by_observation` or `source_unavailable`.

- **Example:** `dev-only`.
- **Not to be confused with:** an [assumption](#assumption), which is the named thing; a claim is
  one use of it in one decision.
- **In the code:** `claim` in `recheck/evidence.py`; `Check` in `recheck/assumptions.py`.

### Cohort

How much of a decision's claims could be assessed, in the
[evidence report](@/evidence-report.md#cohorts). A decision is in the least assessable cohort any
of its claims falls in, so it is never counted as better assessed than its worst claim.

- **Example:** one supported claim and one claim whose source could not be read: `missing_source`.
- **Not to be confused with:** a [state](#state). A cohort says how much could be judged; a state
  says how it came out.
- **In the code:** `COHORTS` and `cohort` in `recheck/evidence.py`.

### Coverage

How many of the five [sources](#source) a run could read. The report shows it first, because a
run that read fewer sources can miss decisions.

- **Example:** "Coverage: 3 of 5 sources checked", when code scanning is off and the token cannot
  read secret scanning alerts.
- **Not to be confused with:** test coverage.
- **In the code:** `report` in `recheck/recheck.py`.

### Decision

One item recheck tracks. It is either an [exception](#exception), which someone decided, or an
alert left open that nobody has decided about. Each decision has an ID that stays the same from
run to run, such as `dependabot-alert-2`. See also [kind](#kind).

- **Example:** `dependabot-alert-2`: bob dismissed a minimist alert as `tolerable_risk`, with no
  comment.
- **Not to be confused with:** a [dismissal](#dismissal), which is one way a decision is made.
- **In the code:** `Decision` in `recheck/analyse.py`.

### Directive

A command to Dependabot in a pull request comment: `@dependabot ignore`, `@dependabot unignore`
or `@dependabot close`. recheck reads directives only from trusted commenters, and only when the
command starts a line of the comment.

- **Example:** a maintainer comments `@dependabot ignore this major version` on a TypeScript
  update.
- **Not to be confused with:** an [assumption](#assumption), which is written for recheck, not
  for Dependabot.
- **In the code:** `dependabot_directive` in `recheck/analyse.py`.

### Dismissal

GitHub's action of closing an alert without fixing it, with a dismissal reason (such as
`tolerable_risk`) and an optional comment. A dismissal by a person makes an
[exception](#exception).

- **Example:** bob dismissed the minimist alert on 2026-02-01, with no comment.
- **Not to be confused with:** [auto-dismissed](#auto-dismissed) alerts, which a rule closed.
- **In the code:** `dismissed_dependabot_alerts` and `code_scanning` in `recheck/analyse.py`.

### Disposition

What GitHub records was done with a finding: accepted, not applicable, deferred, automated,
claimed remediated, untriaged or unclassified. It is not a judgement of whether it was right.

- **Example:** a Dependabot alert dismissed as `tolerable_risk` is `recorded_acceptance`.
- **Not to be confused with:** a [decision](#decision), which is the thing recheck checks, or a
  [state](#state).
- **In the code:** `DISPOSITIONS` and `disposition` in `recheck/evidence.py`.

### Duplicate

A second open issue for the same decision, which overlapping runs can create. recheck keeps the
oldest and closes the others with "Duplicate of #N".

- **In the code:** `one_issue_each` in `recheck/issues.py`.

### EPSS

The Exploit Prediction Scoring System: a probability, from 0 to 1, that an advisory will be
exploited in the next 30 days. GitHub includes it with some advisories. It is a forecast, not
evidence of exploitation.

- **Example:** the tar advisory `GHSA-4` has an EPSS score of 0.42, a 42% chance.
- **In the code:** `epss` in `recheck/analyse.py`; the `elevated_exploitation_probability`
  trigger.

### Evidence

The data a [check](#check) reads to decide whether an assumption holds, with the time it was
observed. Evidence that could not be read, or that is older than the `evidence-days` setting
(7 days by default) when the run checks it, never supports an assumption.

- **Example:** each alert's dependency scope is the evidence for `dev-only`.
- **In the code:** `Evidence` in `recheck/assumptions.py`; `read_evidence` in
  `recheck/analyse.py`.

### Evidence report

An optional JSON file for one run: how each decision was classified and how much could be
assessed. It holds counts, codes and object ids, and nothing that identifies a person or reveals a
secret.

- **Example:** `assessable_ratio: 0.5` means half the decisions had enough evidence to judge every
  claim. It does not mean half are correct.
- **Not to be confused with:** the report a run prints, or [evidence](#evidence), the data a check
  reads.
- **In the code:** `build` in `recheck/evidence.py`; the `--evidence-report` option in
  `recheck/recheck.py`.

### Exception

A decision someone made not to fix something: a [dismissal](#dismissal), a held-back update, or
an auto-triage rule. These docs use "exception" only in plain-language writing, such as the home
page. Elsewhere they say "decision" with the [kind](#kind) "risk accepted".

- **Example:** bob's dismissal of the minimist alert.
- **Not to be confused with:** an untriaged decision, which nobody made.

### Fingerprint

A short code, stored in each issue, made from the parts of a decision a person would want to
hear about: its subject, link, decider, date, reason and triggers. Ages in days and EPSS scores
are left out. When the fingerprint changes, the change is [news](#news).

- **Example:** `<!-- recheck-state: facd5bf032d4e17a -->` in an issue body.
- **In the code:** `state` in `recheck/issues.py`.

### GHSA

A GitHub Security Advisory ID, such as `GHSA-4`. Trigger explanations name an advisory by its
GHSA ID. A decision's subject shows the CVE ID instead, when the advisory has one:
"minimist (CVE-2026-0002, high)".

### Held back

Describes a Dependabot update that a person decided not to take. A pull request is held back
when it was closed without being merged, either by a person or after a [directive](#directive),
and nothing since shows the version was installed.

- **Example:** `dependabot-pr-10`: carol closed "Bump typescript from 5.0.0 to 6.0.0" with the
  comment "Breaks the build."
- **In the code:** `is_held_back_pr` and `held_packages` in `recheck/analyse.py`.

### History

The dated lines at the end of an issue, one for each time its news changed, giving the state,
the triggers and what changed. The newest 20 lines are kept.

- **Example:** `- 2026-06-09: unknown, triggered by no_reason, review_due (cleared new_advisory)`.
- **In the code:** `history_line` and `parse_history` in `recheck/issues.py`.

### Ignore

Dependabot's `@dependabot ignore` command. It stops Dependabot from proposing an update, so
recheck flags it with the `dependabot_ignored` trigger. See also [directive](#directive), and
[Four words that sound alike](#four-words-that-sound-alike).

### Issue marker

A hidden line in each issue body, `<!-- recheck: owner/site dependabot-alert-2 -->`, that ties the
issue to one repository and one decision. recheck only treats an issue as its own when the marker
matches and the title starts with the same decision ID.

- **In the code:** `valid_issue_marker` in `recheck/issues.py`.

### Issues repository

The repository where recheck keeps its issues. By default it is the repository the workflow runs
in, which can differ from the repository being checked.

- **In the code:** the `issues-repo` input in `action.yml`.

### Issues token

The token recheck uses to open, edit and close issues. By default it is the workflow run's own
token.

- **Not to be confused with:** the [read token](#read-token).
- **In the code:** the `issues-token` input in `action.yml`.

### Kind

Whether a decision was made by someone or not:

- **risk accepted:** a person, or an auto-triage rule, decided not to fix it
- **untriaged:** an alert was left open, and nobody has decided about it

Issues carry the label `recheck: risk accepted` or `recheck: untriaged`.

- **Example:** `dependabot-alert-2` is risk accepted; `dependabot-package-npm-tar` is untriaged.
- **In the code:** `Decision.kind` in `recheck/analyse.py`.

### News

A change to a decision that is worth a notification: a new title, or a new
[fingerprint](#fingerprint). News posts a comment on the issue. Any other change, such as an
age going up by a day, leaves the issue unchanged.

- **In the code:** `worth_a_comment` in `recheck/issues.py`.

### Policy

The settings that decide when something needs another look: `review-days` (90),
`epss` (0.1) and `evidence-days` (7), plus how long an open alert may stay open by severity
(critical 7 days, high 30, medium 90, low 180).

- **In the code:** `Policy` in `recheck/analyse.py`.

### Pull

Everything one run read from GitHub about one repository, as one JSON object: the time it was
read, each [source](#source) (or why it could not be read), and the shared-assumptions file. A
**saved pull** is a pull written to a file with `--save`, which can be checked again later with
`--load`.

- **In the code:** `pull` in `recheck/github_pull.py`.

### Read token

The token recheck uses to read the security data. By default it is the workflow run's own token,
which cannot read secret scanning alerts.

- **Not to be confused with:** the [issues token](#issues-token).
- **In the code:** the `read-token` input in `action.yml`.

### Reason

The text recorded with a decision: the dismissal comment, the comment the person wrote when
closing a pull request, or, for an untriaged decision, its status.

- **Example:** "dismissed as tolerable_risk: no comment".
- **Not to be confused with:** an [assumption](#assumption), which is a named, testable part of a
  reason.

### SBOM

The software bill of materials from GitHub's dependency graph: a list of the packages installed
in the repository, with versions. recheck uses it to tell which version is installed.

- **In the code:** `installed_versions` in `recheck/analyse.py`.

### Source

One of the five kinds of security data recheck reads: Dependabot alerts, Dependabot pull
requests, code scanning alerts, secret scanning alerts and the SBOM. A source that is turned off,
or that the token cannot read, is recorded as unavailable. The shared-assumptions file is read
the same way, but is not counted in [coverage](#coverage).

- **In the code:** `SOURCES` in `recheck/github_pull.py`.

### State

How far a decision's reason holds up, judged from its [checks](#check). The first state that
applies is the one used:

1. **contradicted:** the evidence disproves at least one named assumption
2. **unknown:** an assumption could not be tested, or none is named
3. **review_due:** every assumption holds, but the decision is older than `review-days`, or a
   shared assumption it names has expired
4. **supported:** every assumption holds

- **Example:** a decision that names no assumption is `unknown`.
- **Not to be confused with:** the open or closed state of an issue.
- **In the code:** `Decision.state` in `recheck/analyse.py`.

### Trigger

A named reason why a decision needs another look, with an explanation. A decision with at least
one trigger is **flagged**, and gets an issue.

- **Example:** `review_due: decided 120 days ago; decisions are rechecked every 90 days`.
- **In the code:** the `Rules` class in `recheck/analyse.py`; `check_one` in
  `recheck/assumptions.py`.

## Check your understanding

1. What is the difference between a decision and an exception?

    <details><summary>Answer</summary>

    Every exception is a decision, but not every decision is an exception. An untriaged alert
    is a decision that nobody made. See [Decision](#decision) and [Exception](#exception).

    </details>

2. An issue's age goes from 120 days to 121 days, and nothing else changes. Does anyone get a
   notification?

    <details><summary>Answer</summary>

    No. Ages are left out of the fingerprint, so the change is not news, and the issue is
    edited without a comment. See [Fingerprint](#fingerprint) and [News](#news).

    </details>

3. A decision names `dev-only`, and the run could not read the Dependabot alerts. What is its
   state?

    <details><summary>Answer</summary>

    `unknown`. Evidence that could not be read never supports an assumption. See
    [Evidence](#evidence) and [State](#state).

    </details>

## Related pages

- [Home](@/_index.md)
- [Architecture](@/architecture.md)
- [Style guide](@/style.md)
