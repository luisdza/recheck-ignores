# Changelog

Callers pin `v1`, which moves to each release. Changes since `v1` last moved come first.

## Unreleased

Nothing yet.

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
