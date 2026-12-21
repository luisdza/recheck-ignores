+++
title = "Worked examples"
weight = 30

[extra]
group = "Thinking it through"
+++

## On this page

- How the examples on this page are kept true to the code.
- Example 1: an exception found to be wrong on day two.
- Example 2: a shared control expires, and two decisions are flagged at once.
- Example 3: a held-back major version, and the two ways to resolve it.
- Example 4: a critical alert nobody has decided about.
- Example 5: a source that cannot be read.

## Before you read

- [Decisions and triggers](@/decisions-and-triggers.md).
- [Assumptions and states](@/assumptions.md).
- [The issue lifecycle](@/issue-lifecycle.md).

## Summary

Each example starts from the sample data the tests use, `tests/sample.py`, for the fictional
repository `owner/site`, pulled on 2026-06-01. It changes one thing, runs the real code, and shows
the result: the decision, its triggers and state, and the report lines or issue body. Every output
on this page is produced by the code, and the docs build fails if one no longer matches. Where a
test proves the same behaviour, it is named.

## How these examples are kept true

Every block of output on this page is generated. A line such as `<!-- generated: ex1-day0 -->`,
hidden on the site, comes before each one. On every pull request, the docs build runs each
example through the code again, with `docs/check/doc_examples.py`, and fails if a block differs
from what the code produces now. To update the blocks after a deliberate change, run
`python docs/check/check_docs.py --write`.

The decision blocks use one plain layout, not the code's own output format:

- the first line is the decision's ID and subject;
- then who decided it and when, and its kind;
- then the recorded reason, each named assumption with its result, and the state;
- then each trigger with its explanation, or `triggers: none`.

## Example 1: an exception found to be wrong on day two

**The input.** On 2026-06-01, alice dismisses the lodash alert as `not_used`, with the comment
`Only used by the test suite. assumes: dev-only`. lodash is development-scoped.

**Day 0, the same day:**

<!-- generated: ex1-day0 -->
```text
dependabot-alert-1  lodash (CVE-2026-0001, high)
  decided by alice on 2026-06-01, risk accepted
  reason: dismissed as not_used: Only used by the test suite. assumes: dev-only
  dev-only: supported, every observed alert for it is development-scoped
  state: supported
  triggers: none
```

No issue opens: the decision has no triggers.

**Day 2, 2026-06-03:** lodash is now a runtime dependency.

<!-- generated: ex1-day2 -->
```text
dependabot-alert-1  lodash (CVE-2026-0001, high)
  decided by alice on 2026-06-01, risk accepted
  reason: dismissed as not_used: Only used by the test suite. assumes: dev-only
  dev-only: contradicted, lodash is a runtime dependency (GHSA-1)
  state: contradicted
  trigger: assumption_contradicted  dev-only: lodash is a runtime dependency (GHSA-1)
```

An issue opens, 88 days before the 90-day review was due. Its title:

<!-- generated: ex1-title -->
```text
[dependabot-alert-1] lodash (CVE-2026-0001, high): assumption_contradicted
```

Its body:

<!-- generated: ex1-issue -->
```markdown
<!-- recheck: owner/site dependabot-alert-1 -->
<!-- recheck-state: 18f9e81137f142fc -->
**lodash (CVE-2026-0001, high)** in `owner/site`

### Decision or status

- Recorded by: alice, 2026-06-01
- Recorded reason or status: dismissed as not\_used: Only used by the test suite. assumes: dev-only
- Kind: risk accepted
- State: `contradicted`

### Assumptions

- `dev-only`: contradicted, lodash is a runtime dependency (GHSA-1)

### Why review?

- `assumption_contradicted`: dev-only: lodash is a runtime dependency (GHSA-1)

These signals suggest a review; they do not prove a recorded decision is wrong.

### Next step

[Review the alert](https://github.com/owner/site/security/dependabot/1) and decide whether to fix it or update the recorded decision.

This issue closes only with positive evidence of resolution or a fresh decision. Review remains open if evidence is insufficient.

### History

- 2026-06-03: `contradicted`, triggered by `assumption_contradicted` (opened)
```

**Proof:**
[`test_a_90_day_exception_is_invalidated_on_day_two`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

## Example 2: a shared control expires

**The input.** The repository defines one shared assumption:

```json
{"waf-blocks-admin": {"description": "The WAF blocks /admin from the internet",
                      "owner": "platform", "expires": "2026-06-30"}}
```

Two dismissals name it: alice's on lodash (`Admin only. assumes: waf-blocks-admin`) and bob's on
express (`Behind the WAF. assumes: waf-blocks-admin`).

**Pulled on 2026-06-01, before it expires:** both decisions are `supported`, with no triggers.

<!-- generated: ex2-before -->
```text
dependabot-alert-1  lodash (CVE-2026-0001, high)
  decided by alice on 2026-05-02, risk accepted
  reason: dismissed as not_used: Admin only. assumes: waf-blocks-admin
  waf-blocks-admin: unknown, The WAF blocks /admin from the internet (attested, owned by platform, until 2026-06-30; unverified)
  state: unknown
  trigger: assumption_unverifiable  waf-blocks-admin: The WAF blocks /admin from the internet (attested, owned by platform, until 2026-06-30; unverified)
dependabot-alert-8  express (CVE-2026-0008, high)
  decided by bob on 2026-05-10, risk accepted
  reason: dismissed as tolerable_risk: Behind the WAF. assumes: waf-blocks-admin
  waf-blocks-admin: unknown, The WAF blocks /admin from the internet (attested, owned by platform, until 2026-06-30; unverified)
  state: unknown
  trigger: assumption_unverifiable  waf-blocks-admin: The WAF blocks /admin from the internet (attested, owned by platform, until 2026-06-30; unverified)
```

The report's shared-assumptions table:

<!-- generated: ex2-before-table -->
```markdown
| Assumption | Owner | Expires | Status | Decisions resting on it |
|---|---|---|---|---|
| `waf-blocks-admin` | platform | 2026-06-30 | attested (unverified) | 2: dependabot-alert-1, dependabot-alert-8 |
```

**Pulled on 2026-07-01, after it expired:** both decisions change in the same run.

<!-- generated: ex2-after -->
```text
dependabot-alert-1  lodash (CVE-2026-0001, high)
  decided by alice on 2026-05-02, risk accepted
  reason: dismissed as not_used: Admin only. assumes: waf-blocks-admin
  waf-blocks-admin: unknown, recorded, owned by platform, until 2026-06-30, now expired: confirm it still holds
  state: unknown
  trigger: review_due  waf-blocks-admin: recorded, owned by platform, until 2026-06-30, now expired: confirm it still holds
dependabot-alert-8  express (CVE-2026-0008, high)
  decided by bob on 2026-05-10, risk accepted
  reason: dismissed as tolerable_risk: Behind the WAF. assumes: waf-blocks-admin
  waf-blocks-admin: unknown, recorded, owned by platform, until 2026-06-30, now expired: confirm it still holds
  state: unknown
  trigger: review_due  waf-blocks-admin: recorded, owned by platform, until 2026-06-30, now expired: confirm it still holds
```

<!-- generated: ex2-after-table -->
```markdown
| Assumption | Owner | Expires | Status | Decisions resting on it |
|---|---|---|---|---|
| `waf-blocks-admin` | platform | 2026-06-30 | expired | 2: dependabot-alert-1, dependabot-alert-8 |
```

Each issue names the other decision in its Assumptions section. The issue for
`dependabot-alert-8`:

<!-- generated: ex2-issue-assumptions -->
```markdown
### Assumptions

- `waf-blocks-admin`: unknown, recorded, owned by platform, until 2026-06-30, now expired: confirm it still holds
- `waf-blocks-admin` is also behind: dependabot-alert-1
```

**To resolve it:** the platform owner confirms the WAF rule still holds, and moves `expires` to a
later date. On the next run, both remain unverified attestations; the expiry trigger is replaced by an unverifiable-assumption trigger.

**Proof:**
[`test_one_expired_control_flags_every_decision_resting_on_it_in_one_run`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

## Example 3: a held-back major version

**The input.** On 2026-04-02, carol closes Dependabot's pull request #10,
`Bump typescript from 5.0.0 to 6.0.0`, with the comment `Breaks the build.` On 2026-05-15,
Dependabot opens #11, `Bump typescript from 5.0.0 to 6.1.0`. The SBOM shows typescript 5.0.0
installed.

**The result:** the state is `unknown`, because the reason names no assumption.

<!-- generated: ex3-result -->
```text
dependabot-pr-10  typescript held at 5.0.0, not 6.0.0
  decided by carol on 2026-04-02, risk accepted
  reason: Breaks the build.
  state: unknown
  trigger: newer_version  Dependabot #11 proposes 6.1.0
```

The issue's title, which an earlier run opened as issue #7:

<!-- generated: ex3-title -->
```text
[dependabot-pr-10] typescript held at 5.0.0, not 6.0.0: newer_version
```

**Resolution A: hold again, with a reason.** On 2026-06-02, carol closes #11 with the comment
`6.x still breaks the build; migrating in Q3.` On the next run:

<!-- generated: ex3-resolution-a -->
```text
dependabot-pr-10  not a decision
dependabot-pr-11  typescript held at 5.0.0, not 6.1.0
  decided by carol on 2026-06-02, risk accepted
  reason: 6.x still breaks the build; migrating in Q3.
  state: unknown
  triggers: none
issue #7: left as it was (not edited, commented on or closed)
```

- #10 is no longer a decision: for each package, only the newest held-back pull request counts.
- #11 is the decision on record, with carol's reason and no triggers, so it needs no issue.
- The issue for `dependabot-pr-10` stays open pending confirmation of its disposition.

**Resolution B: upgrade.** On 2026-06-02, #11 is merged. On the next run:

<!-- generated: ex3-resolution-b -->
```text
dependabot-pr-10  not a decision
dependabot-pr-11  not a decision
issue #7: left as it was (not edited, commented on or closed)
```

The hold has ended, because a later pull request was merged past 6.0.0. Neither #10 nor #11 is a
decision in the current analysis. The older review stays open until its exact disposition can be verified.

When Dependabot proposes 7.0.0 after resolution A, `newer_version` fires again. That is intended:
each new release asks whether the reason still holds.

**Proof:**
[`test_a_held_back_update_reopens_when_a_newer_version_is_proposed`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py)
for the trigger. No test covers the two resolutions; the generated blocks above are checked on
every docs build instead.

## Example 4: a critical alert nobody has decided about

**The input.** The tar package has two open alerts: GHSA-4, critical, opened 2026-05-12, with an
EPSS score of 42%; and GHSA-7, low, opened 2026-05-30. No pull request would fix them.

**The result:**

<!-- generated: ex4-result -->
```text
dependabot-package-npm-tar  tar: 2 open alerts, worst critical
  decided by nobody, untriaged
  reason: open; no matching pull request identified; all fixed by 9.0.0
  state: unknown
  trigger: past_due  GHSA-4 is critical and open 20 days; the limit is 7
  trigger: elevated_exploitation_probability  GHSA-4: EPSS 42% chance of exploitation in 30 days
```

The report puts it in a different group from decisions someone made. The first group is cut to
one line here:

<!-- generated: ex4-report -->
```markdown
#### Risk accepted: is the reason still true? (4)

- **[dependabot-alert-2](https://github.com/owner/site/security/dependabot/2)** minimist (CVE-2026-0002, high): `no_reason` dismissed without a comment; `review_due` decided 120 days ago; decisions are rechecked every 90 days; `new_advisory` since then: GHSA-3 (medium)
- ...

#### Not yet triaged: nobody has decided (1)

- **[dependabot-package-npm-tar](https://github.com/owner/site/security/dependabot?q=is%3Aopen%20package%3Atar)** tar: 2 open alerts, worst critical: `past_due` GHSA-4 is critical and open 20 days; the limit is 7; `elevated_exploitation_probability` GHSA-4: EPSS 42% chance of exploitation in 30 days
```

**The difference:** minimist's alert was dismissed by bob, so the question is whether his decision
still holds. tar's alerts were never decided, so the question is why nobody has acted. Its issue has
the `recheck: untriaged` label.

**Proof:**
[`test_open_alerts_are_grouped_per_package_and_flagged_past_their_severity_limit`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py)
and
[`test_the_report_separates_accepted_risk_from_alerts_nobody_triaged`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

## Example 5: a source that cannot be read

**The input.** alice's dismissal of `js/sql-injection` in `src/db.js` is 151 days old, so
`code-scanning-20` is flagged, and an earlier run opened issue #9 for it:

<!-- generated: ex5-before -->
```text
code-scanning-20  js/sql-injection in src/db.js (high)
  decided by alice on 2026-01-01, risk accepted
  reason: dismissed as false positive: Input is a constant.
  state: unknown
  trigger: review_due  decided 151 days ago; decisions are rechecked every 90 days
```

In today's run, GitHub refuses the code scanning alerts:
`Code scanning is not enabled for this repository`.

**The report's coverage section:**

<!-- generated: ex5-coverage -->
```markdown
**Coverage: 4 of 5 sources checked.**

**Incomplete coverage:** Code scanning alerts unavailable. Results are based only on the sources that were checked.

| Source | State |
|---|---|
| Dependabot alerts | 7 read |
| Dependabot pull requests | 6 read |
| Code scanning alerts | unavailable (Code scanning is not enabled for this repository) |
| Secret scanning alerts | 2 read |
| Dependency graph (SBOM) | 2 packages |
```

**What happens to issue #9:**

<!-- generated: ex5-sync -->
```text
code-scanning-20  not a decision in this run
issue #9: left as it was (not edited, commented on or closed)
```

The run found no code scanning decisions, but that is because it could not look, not because they
were resolved. Closing the issue would wrongly say the decision no longer needs a look.

**Proof:**
[`test_never_closes_an_issue_whose_source_could_not_be_read`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_issues.py)
and
[`test_report_warns_when_coverage_is_partial_or_absent`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

## Check your understanding

1. In example 1, why does the issue open on day 2 rather than on day 90?

    <details><summary>Answer</summary>

    The reason was tested, not its age: on day 2, `dev-only` is contradicted. See
    [Example 1](#example-1-an-exception-found-to-be-wrong-on-day-two).

    </details>

2. In example 3, resolution A, why does the issue for `dependabot-pr-10` stay open?

    <details><summary>Answer</summary>

    #10 is no longer a decision: for each package, only the newest held-back pull request counts,
    and that is now #11, which has a reason and no triggers. See
    [Example 3](#example-3-a-held-back-major-version) and
    [Held-back updates in full](@/decisions-and-triggers.md#held-back-updates-in-full).

    </details>

3. In example 5, code scanning is turned back on the next day, and alice has not decided again.
   What happens to the issue?

    <details><summary>Answer</summary>

    It stays open without an edit, because only the age in `review_due` changed.
    See [Example 5](#example-5-a-source-that-cannot-be-read) and
    [What counts as news](@/issue-lifecycle.md#what-counts-as-news).

    </details>

## Related pages

- [Test your understanding](@/self-test.md), for more questions like these.
- [Limits and open questions](@/limits.md).
