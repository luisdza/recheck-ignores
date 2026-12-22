+++
title = "Assumptions and states"
weight = 22

[extra]
group = "How it works"
+++

## On this page

- How to name what a decision assumes, and where to write it.
- The five built-in [assumptions](@/glossary.md#assumption): the
  [evidence](@/glossary.md#evidence) each one reads, and when it holds.
- Shared assumptions, which a repository defines for itself.
- When evidence is too old, or missing, to support an assumption.
- How the results become the decision's [state](@/glossary.md#state).

## Before you read

- [Decisions and triggers](@/decisions-and-triggers.md), for what a decision is.
- The [glossary](@/glossary.md), for [check](@/glossary.md#check) and
  [reason](@/glossary.md#reason).

## Summary

A person names what a decision assumes by writing `assumes: dev-only, no-fix` in its comment. Each
run tests every named assumption against the data it read, and finds it supported, contradicted or
unknown. Evidence that could not be read, or is older than `evidence-days`, makes an assumption
unknown, never supported. The decision's state is the worst result: contradicted, then unknown,
then review_due, then supported. A decision that names no assumption is unknown, because nothing
about it was tested.

## Naming assumptions

- **The syntax:** `assumes:` followed by one or more names, separated by commas. `assume:` also
  works, and case does not matter. Names are lowercase letters, digits and hyphens.
- **Where it can be written:** anywhere in the comment that records the decision. That is the
  dismissal comment of a Dependabot or code scanning alert, the resolution comment of a secret
  scanning alert, or the closing comment on a Dependabot pull request.
- **Several mentions** in one comment are combined, in the order they first appear. For example,
  `assume: no-fix; assumes: no-fix, not-installed` names `no-fix` and `not-installed`.
- **Length:** GitHub allows at most 280 characters in a Dependabot alert's dismissal comment, so
  name assumptions briefly. A shared assumption can hold the long explanation, in a file.

An example comment: `Only the test suite imports it. assumes: dev-only`

## The built-in assumptions

| Name | Means | Can be tested for | Reads |
|---|---|---|---|
| `dev-only` | Only a development dependency is affected | Dependabot alerts and held-back updates | Alert scopes; then Dependabot's pull request titles |
| `not-installed` | The package is not installed | Dependabot alerts and held-back updates | The [SBOM](@/glossary.md#sbom) |
| `no-fix` | No fixed version is published | Dependabot alerts | The alert's first patched version |
| `low-exploitation` | The EPSS score is below the threshold | Dependabot alerts | The alert's [EPSS](@/glossary.md#epss) score |
| `secret-inactive` | The secret no longer works | Secret scanning alerts | GitHub's validity check |

Naming a built-in for a kind of decision it cannot be tested for, such as `dev-only` on a code
scanning alert, gives `assumption_unverifiable`.

### dev-only

- **Contradicted** when any alert for the package is runtime-scoped.
- **Supported** when all observed applicable dismissed-package alerts are development-scoped.
- **Otherwise,** it reads the titles of the decision's pull requests, newest first. A title with
  `(deps-dev)` is insufficient current evidence, and a title with `(deps)` signals production scope.
- **Unknown** when neither gives an answer.
- **Weak point:** for a held-back update with no alerts, the answer comes from Dependabot's title
  prefix alone. That prefix reflects how Dependabot classified the dependency when it opened the
  pull request.
- **What to expect for a package with no alerts,** such as `typescript`: a `(deps-dev)` title
  gives unknown, never supported. The decision's state stays `unknown`, and it keeps an
  `assumption_unverifiable` trigger, for as long as the hold lasts. Name `dev-only` there to be
  told if the title ever says `(deps)`, or if an alert for the package turns out runtime-scoped,
  not to make the decision supported. The issue says so in a note under its assumptions.

### not-installed

- **Contradicted** when the SBOM lists the package, at any version.
- **Unknown** when the validated SBOM lists none of the decision’s packages. Graph coverage cannot establish absence from deployment.
- **Unknown** when no package is known for the decision.
- **Weak point:** the SBOM lists what GitHub's dependency graph found in the repository's manifests
  and lock files. A package installed another way does not appear.

### no-fix

- **Contradicted** when any alert behind the decision has a first patched version.
- **Supported** when each applicable advisory explicitly records a null patched version and a fresh dated observation. Missing or mismatched fields are unknown.

### low-exploitation

- **Unknown** when a score is absent, invalid, undated or stale.
- **Contradicted** when the highest score is at or above the `epss` setting (default 10%). The
  decision then also has `elevated_exploitation_probability`.
- **Supported** when every applicable score is valid, fresh, dated and below the setting.

### secret-inactive

- **Contradicted** when GitHub's validity check says the secret still works.
- **Supported** when every check provides a fresh, dated inactive validity observation.
- **Unknown** when GitHub cannot check, which it reports as `unknown`.

## Shared assumptions

A repository can define its own assumptions, such as a compensating control that many decisions
rest on, in `.github/recheck-assumptions.json`. The file is optional.

```json
{
  "waf-blocks-admin": {
    "description": "The WAF blocks /admin from the internet",
    "owner": "platform",
    "expires": "2026-06-30"
  }
}
```

- **Name:** lowercase letters, digits and hyphens. A built-in name cannot be redefined.
- **description:** required.
- **owner:** optional. It names who answers for the control.
- **expires:** required, as `YYYY-MM-DD`.

### What a shared assumption's result is

| Situation | Result | Trigger |
|---|---|---|
| Defined, and not yet expired | unknown (attested) | `assumption_unverifiable` |
| Defined, and its `expires` date has passed | unknown (expired) | `review_due` |
| Defined wrongly, such as without `expires` | unknown | `assumption_unverifiable` |
| Not defined in the file | unknown | `assumption_unverifiable` |
| The file could not be read, or will not parse | unknown | `evidence_unavailable` |

A shared assumption is a recorded attestation. Recheck cannot test the compensating control, so the result remains unknown before and after expiry. The design
decision is [shared assumptions in JSON, each with an expiry](@/design/05-shared-assumptions-json-with-expiry.md). When it
expires, every decision that names it gets `review_due` in the same run. The report then lists
the assumption with every decision resting on it, and each issue names the other decisions that
share it. Renewal alone does not verify a control.

Each wrong definition gives its own error, such as `expires is required, as YYYY-MM-DD`. A file that
is not valid JSON gives the line, such as `line 3: Expecting value`.

## Evidence that is missing or old

Each assumption needs evidence from one [source](@/glossary.md#source): the SBOM for
`not-installed`, the shared-assumptions file for a shared assumption, and the decision's own source
for the rest.

- **Missing:** when that source could not be read, the assumption is unknown, with
  `evidence_unavailable`.
- **Old:** when the evidence is older than `evidence-days` (default 7 days), the assumption is
  unknown, with `evidence_stale`.
- **The retrieval time** dates the provider response. SBOM generation, EPSS and validity observation times are evaluated separately. Undated, malformed or future evidence cannot provide positive support.
- **The age is judged when the run checks it,** not when the data was pulled. A saved pull analysed
  again later is not evidence that an assumption holds today. The design decision is
  [evidence age is judged at check time](@/design/06-evidence-age-at-check-time.md).

In a live run, `evidence_stale` rarely fires. GitHub generates the SBOM when it is requested, and the
other sources are pulled moments before the check. It fires for a saved pull analysed later, and
for an SBOM whose generation date is old.

## Decision states

### Which state a decision is in

This diagram shows how a decision's state is chosen: the first state that applies wins.

```mermaid
flowchart TD
  contradicted{Any assumption contradicted?}
  unknown{No assumption named, or any unknown?}
  due{Any review_due trigger?}
  c>contradicted]
  u>unknown]
  r>review_due]
  s>supported]
  contradicted -- yes --> c
  contradicted -- no --> unknown
  unknown -- yes --> u
  unknown -- no --> due
  due -- yes --> r
  due -- no --> s
```

The same information as a list:

1. If any named assumption is contradicted, the state is `contradicted`.
2. Otherwise, if no assumption is named, or any is unknown, the state is `unknown`.
3. Otherwise, if the decision has a `review_due` trigger, the state is `review_due`.
4. Otherwise, the state is `supported`.

The state is shown in the report's table of every decision, and in each issue's body. It is not
in the issue's title: the design decision is
[the state goes in the body, not the title](@/design/04-state-in-the-body.md).

### How one decision's state changes over time

This diagram shows one decision across several runs.

```mermaid
stateDiagram-v2
  [*] --> supported: dismissed with assumes dev-only
  supported --> contradicted: the package becomes a runtime dependency
  contradicted --> supported: dismissed again with a reason that is true
  supported --> review_due: 90 days pass
  review_due --> supported: decided again
```

The same information as a list:

1. A person dismisses an alert with `assumes: dev-only`. While every alert for the package is
   development-scoped, the decision is `supported`.
2. The package becomes a runtime dependency. The decision is `contradicted`, and an issue opens.
3. The person records a fresh decision with a reason that is true. It is `supported` again, and
   the issue closes.
4. After 90 days, the decision is `review_due` until someone decides again.

## Check your understanding

1. An alert is dismissed with `assumes: dev-only, no-fix`. Every alert for the package is
   development-scoped, and a fixed version has been published. What is the decision's state?

    <details><summary>Answer</summary>

    `contradicted`. `dev-only` is supported, but `no-fix` is contradicted by the published fix,
    and contradicted wins. See [Which state a decision is in](#which-state-a-decision-is-in) and
    [`test_a_published_fix_contradicts_no_fix`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

2. A decision names `not-installed`, and the SBOM could not be read. Is the assumption supported?

    <details><summary>Answer</summary>

    No. It is unknown, with `evidence_unavailable`. Missing evidence never supports an assumption.
    See [Evidence that is missing or old](#evidence-that-is-missing-or-old) and
    [`test_an_unreadable_sbom_makes_not_installed_unknown_never_supported`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

3. A saved pull from 20 days ago is analysed today. Its decision names `no-fix`. What happens?

    <details><summary>Answer</summary>

    `no-fix` is unknown, with `evidence_stale`: the evidence is 20 days old when checked, more than
    the default 7. See [Evidence that is missing or old](#evidence-that-is-missing-or-old) and
    [`test_evidence_older_than_the_limit_cannot_support_an_assumption`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

4. Two decisions name `waf-blocks-admin`, which expired yesterday. What state is each in?

    <details><summary>Answer</summary>

    Both are `unknown` with `review_due` in the same run. An expired shared attestation
    adds `review_due`. See [Shared assumptions](#shared-assumptions) and
    [`test_one_expired_control_flags_every_decision_resting_on_it_in_one_run`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

5. A decision's comment says "Only in tests." and names no assumption. What is its state?

    <details><summary>Answer</summary>

    `unknown`, because nothing about it was tested. See
    [Which state a decision is in](#which-state-a-decision-is-in) and
    [`test_a_decision_without_assumptions_is_unknown_and_unchanged`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).

    </details>

## Related pages

- [Decisions and triggers](@/decisions-and-triggers.md), for every trigger.
- [Worked examples](@/examples.md), for the day-two example and the expired control.
- [Limits and open questions](@/limits.md), for the questions about untested controls.
