# Changelog

Each release is a version tag, such as `v1.2.0`, that never moves. Changes not yet released come
first. Until v1.2.0, a `v1` tag also moved to each release; the entries headed `v1 at COMMIT` are
from then.

## Unreleased

## v1.3.0 — 2026-12-30

One new way to end a held-back update. Inputs and the evidence report schema are unchanged. A
comment with a `recheck: removed` line no longer counts as the decider's reason.

- Retire a held-back update whose dependency was removed. A trusted `recheck: removed` comment with
  a reason, on the closed pull request, stops it being flagged while a fresh SBOM lists none of its
  packages; the report lists it and its issue closes. Before, such a hold could never end
  ([#77](https://github.com/luisdza/recheck-ignores/issues/77)).
- Stop moving a `v1` tag; it is removed. Pin an exact version, such as `v1.2.0`, and add
  Dependabot's `github-actions` updates to get each release as a pull request. A workflow that
  still says `@v1` fails with "unable to resolve action": change it to `@v1.2.0`. See
  [decision 13](https://luisdza.github.io/recheck-ignores/design/13-exact-version-tags/).
- The docs check fails while the README, the examples or the guides name any version but the
  newest release, so a release always updates what callers copy.
- The release guide runs the integration fixture on the release commit before tagging.

## v1.2.0 — 2026-12-22

Fixes and one new trigger for held-back Dependabot updates. Issue IDs, inputs and the evidence report
schema are unchanged. Some issues may open, and some held-back decisions may change their reason or
assumptions, as the notes below say.

- Add `command_not_obeyed`: a Dependabot pull request still open more than an hour after a trusted
  `@dependabot ignore` or `@dependabot close` is now a decision, with the held-back update's own ID.
  Before, a command Dependabot did not obey recorded nothing, and nothing showed it.
- Read `assumes:` from the decider's own words only. A declaration that ended the comment, such as
  `... assumes: dev-only`, ran into the note recheck adds for an ignored update, and was reported as
  `invalid-declaration`.
- Take the reason for a command from the comment that gave it, when that comment has words besides
  the command, so a later remark by the same person no longer replaces it and drops its `assumes:`.
- An issue whose `dev-only` rests on Dependabot's title alone now says, under its assumptions, why
  it stays unknown. The note is a silent edit: it posts no comment.
- Pulls record when each pull request was last closed (`lastClosedAt`), so an ignore Dependabot
  obeyed before someone reopened the pull request is not reported as `command_not_obeyed`.
- A trusted `@dependabot reopen` ends a hold only once the pull request was reopened: it is open,
  or was closed again after the command. Before, the command alone ended it, so a hold could
  disappear while Dependabot still enforced the ignore. An issue may open for such a hold.
- Document that GitHub lists `@dependabot unignore` only among its grouped-update commands, that
  `dev-only` on an update with no alerts stays unknown for as long as the hold lasts, and that
  reopening the pull request ends a hold.

## v1.1.1 — 2026-12-22

Fixes to held-back Dependabot updates. Issue IDs, titles, inputs and the evidence report schema are
unchanged. Some held-back issues may close, drop a package, or open, as the notes below say.

- Apply a trusted `@dependabot unignore <dependency>` given on another Dependabot pull request for
  the same ecosystem, directory and target branch, once Dependabot has closed that pull request.
  Pulls now record each pull request's target branch.
- A grouped pull request closed by Dependabot after `@dependabot ignore <dependency>` holds back
  only the dependencies still ignored, and its reason names only those ignores.
- An earlier ignore of a package is no longer hidden when a later pull request for it at a lower
  version is closed.
- A conditional unignore, such as `unignore tar 4.x`, no longer ends the whole ignore, and a bare
  `@dependabot unignore`, which GitHub does not document, no longer ends every ignore.

## v1.1.0 — 2026-12-22

Additive: nothing about the printed report, the issues, the issue IDs or the v1 states changes. The
new evidence report is off unless you ask for it.

- Add an opt-in evidence report (`evidence-report` input, `--evidence-report PATH`): a versioned,
  minimized JSON file that classifies each decision by disposition, claim outcome and cohort, with
  denominators that keep every unknown. It holds no comment text, logins, URLs or secrets, and says
  `not_assessed` for authorization. The printed report, the issues and the states are unchanged.
- Give each claim a reason code and a basis (`observed`, `indirect`, `attested` or `absent`).
- Record the numeric repository id in a pull, so a rename is recognised.
- Document the model in decision 12: seven things kept apart, rebuttal against undercutting, and
  how the model maps to the v1 states.
- Check the evidence report page against the code in the docs build.

## v1.0.1 — 2026-12-21

- Migrate to GitHub’s asynchronous SPDX SBOM API. Validate report identity and graph shape, restrict redirects, download without credentials, and bound polling and retries.
- Validate assumption declarations, patch applicability, score ranges and evidence times. Treat shared controls as attestations and distinguish graph observations from deployment absence.
- Prevent replay writes and cross-repository publication. Require trusted issue creator and repository IDs, verify management metadata, retain unresolved reviews, and bound mutations.
- Keep the v1 input names and default issue-sync behavior. The explicit report-only example remains read-only for issues, labels and alerts.
- Fixed adversarial oracle: 23 labelled cases, 3 supported, 3 contradicted, 17 unknown, 0 false-supported out of 20 cases where support was unjustified, and 0 false-rejected out of 3 supported cases. The unknown cohort includes invalid, stale, missing, unavailable and attestation-only evidence. These results apply to the fixture corpus.
- External synthetic integration: [read-only SBOM run](https://github.com/luisdza/recheck-ignores-integration/actions/runs/50895051301), [review creation](https://github.com/luisdza/recheck-ignores-integration/actions/runs/50895260659), and [unchanged repeat run](https://github.com/luisdza/recheck-ignores-integration/actions/runs/50895464019). The minimum workflow token read four of five sources; secret scanning requires a separate read token.

## v1.0.0 — 2026-12-21

First stable release of Recheck Ignores with a permanent version tag.

- Reassess ignored and deferred Dependabot, code scanning and secret scanning findings.
- Test named assumptions using current evidence, including expiry and shared assumptions.
- Keep one review issue per flagged decision, with a history of meaningful changes.
- Offer report-only onboarding, documented minimum permissions and a security policy.
- Recognise possible private-member ignore commands followed closely by a Dependabot closure.
- Read truncated closed PR comment histories within a bounded budget and avoid claiming a missing reason when evidence is incomplete.
- Document the external integration fixture and generated review issue.

## 2026-12-21: `v1` at `5abf071`

Pull requests #18, #19 and #20.

### Changed

- The `likely_exploited` trigger is now `elevated_exploitation_probability`. It is based only on
  EPSS, a forecast of exploitation in the next 30 days, not on evidence of exploitation. Open
  issues are retitled without a comment.
- The README leads with what recheck is for: testing the reason behind each exception, not
  rescanning for vulnerabilities.

### Added

- Decisions can name what they assume (`assumes: dev-only`), and each run tests it: `dev-only`,
  `not-installed`, `no-fix`, `low-exploitation` and `secret-inactive`.
- Each decision has a state: `contradicted`, `unknown`, `review_due` or `supported`.
- Evidence that could not be read, or is older than the new `evidence-days` input, never
  supports an assumption.
- Shared assumptions in `.github/recheck-assumptions.json`, each with an expiry, and a report of
  every decision resting on each.
- A dated history in each issue.
- Accepted risk and untriaged alerts are reported and labelled apart; the new `untriaged` input
  can leave untriaged alerts out.

## 2026-12-21: `v1` at `a4cbeec`

Pull request #5.

### Fixed

- The reason given by whoever closed a Dependabot pull request counts even when their
  organization membership is private. Such decisions were wrongly flagged `no_reason`.

## 2026-12-21: `v1` at `e514f1d`

Pull requests #1 to #4.

### Changed

- Packages are matched by ecosystem and manifest directory, not by name alone.
- Auto-dismissed alerts are one decision per ecosystem and dependency scope, flagged for what a
  rule dismissed (a high or critical alert), never for its age.
- Issues are edited silently when only ages or EPSS scores change; a comment is posted only for
  news. Duplicate issues from overlapping runs are closed.

### Fixed

- A private repository's findings are never written to a public workflow run's log or summary.
- A newer commit SHA proposed after an update was held back is reported as a newer version.

## `v1` at `0e17390`

The first release: a composite GitHub Action.
