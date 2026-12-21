# Changelog

Callers pin `v1`, which moves to each release. Changes since `v1` last moved come first.

## Unreleased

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
