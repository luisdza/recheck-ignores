+++
title = "12. Evidence, claims and review are kept apart"
weight = 12
+++

## On this page

- Seven things recheck keeps apart, so that "supported" is never read as "safe" or "approved".
- How a claim can be rebutted, undercut, unestablished, or simply due for review.
- How things are identified, how the model maps to the v1 states, and what was decided.
- Who owns which part, and what is deliberately not built.

## Before you read

- [Decisions and triggers](@/decisions-and-triggers.md) and
  [Assumptions and states](@/assumptions.md).
- Design decisions [1](@/design/01-standard-library-and-gh.md),
  [2](@/design/02-issues-only.md) and [3](@/design/03-silent-edits-comments-for-news.md), which
  this decision keeps.

## Summary

recheck observes records on GitHub. It cannot see what is deployed, whether a control works, or
whether a person had the authority to accept a risk. So the model keeps seven things apart: what
GitHub records was done, the evidence read, the claim a reason makes, how the evidence relates to
the claim, how the claim came out, whether a human authorized it, and whether recheck asks for a
look. The v1 states are unchanged. The [evidence report](@/evidence-report.md) is added beside them,
and it says `not_assessed` for authorization every time.

## Context

The v1 states are `supported`, `contradicted`, `unknown` and `review_due`. They answer one
question: did the claims a reason names hold against what was read? A reader can take
`supported` to mean the risk is acceptable, or approved. It means neither. A dismissal that GitHub
records is also not an approval: GitHub records who clicked, not whether they were allowed to.

## Decision

### Seven things kept apart

This diagram shows the seven things, and which ones recheck can observe.

```mermaid
flowchart LR
  record([1 Observed disposition])
  evidence([2 Scoped evidence])
  claim[3 Claim]
  support[4 Support relation]
  outcome[5 Outcome]
  human((6 Human authorization))
  review>7 Review state]
  record --> claim
  evidence --> support
  claim --> support
  support --> outcome
  outcome --> review
  human -. not observed .-> review
```

The same information as a list:

1. The observed disposition is something GitHub records. Evidence is also read from GitHub. Both
   are observations.
2. A claim is stated by a person, in the reason. The support relation is configured by recheck.
3. The outcome comes from the evidence, the claim and the support relation.
4. The review state follows from the outcome and from other triggers, such as age.
5. Human authorization is not observed. The dotted line is the one link recheck cannot make.

| # | Thing | What it is | Example | In the report |
|---|---|---|---|---|
| 1 | Observed disposition | What GitHub records someone, or a rule, did with a finding | bob dismissed an alert as `tolerable_risk` | `disposition` |
| 2 | Scoped evidence | A record read from a source, with where it came from and when it was observed | the alert's dependency scope, read at 2026-06-01 | `claims[].references`, `claims[].observed_at` |
| 3 | Factual claim | A statement the reason makes, named after `assumes:` | `dev-only` | `claims[].name` |
| 4 | Support relation | The configured link between evidence and claim: which source can speak to which claim, for which kind of decision, and how fresh it must be | the dependency scope speaks to `dev-only` for a Dependabot alert, not for a code scanning alert | `claims[].evidence_is`, and the outcomes `not_applicable` and `stale_or_undated` |
| 5 | Outcome | How the claim came out against the evidence | contradicted | `claims[].outcome`, `cohort` |
| 6 | Human authorization | Whether a person with authority accepted the risk | nobody has said | `authorization`, always `not_assessed` |
| 7 | Review state | Whether recheck asks for another look, and why | `review_due` | `state`, `review_reasons` |

A true claim can sit beside an outstanding review, and a dismissal that was observed can have no
recorded authorization. No row implies another. In particular, `supported` is an outcome (5)
and says nothing about authorization (6).

### Rebuttal, undercutting, absence and review

Four different things can make a decision need another look. They are kept apart because the right
response differs.

| Name | What it means | Example | What recheck does |
|---|---|---|---|
| Rebuttal | Evidence says the claim itself is false | `dev-only`, but the alert's scope is `runtime` | Outcome `contradicted_by_observation`. Observed. |
| Undercutting | The claim may be true, but it no longer supports the conclusion | `dev-only` is true, but that dependency now runs in a build that has deployment secrets | Not observed. recheck has no record of it, and does not guess. |
| Absence or insufficiency | The evidence does not establish the claim either way | `not-installed`, when the dependency graph lacks the package | Outcome `insufficient_evidence`, or `source_unavailable`, or `stale_or_undated`. Never "supported". |
| Policy review | Neither the claim nor its support has changed; the rules ask for a look | the decision is 120 days old and the review period is 90 | A trigger such as `review_due`. |

Only rebuttal and the three kinds of insufficiency are observed. A scoped piece of conflicting
evidence is a **conflict**, not a proof that the claim is false everywhere: it is true of what was
read, for the scope it was read in. Undercutting is named so that nobody assumes recheck checks it.
Nothing assumes a deployment context, a person's authority, or a policy that is not written down.

### Identifiers

Each identifier exists only where something needs it.

| What | Identifier | Notes |
|---|---|---|
| The repository | The numeric repository `id` | A rename changes the name and not the `id`. Pulls saved before this decision have no `id`, and say `null`. |
| A source record | Its type and native number: `dependabot_alert` 2, `pull_request` 10 | Native objects keep their native numbers. |
| An observed event | The record, plus `decided_at` | recheck keeps the time GitHub gave, and marks it when it fell back to another. |
| A decision, and its managed issue | The ID `dependabot-alert-2` and the like | Unchanged. Issues are matched by it. |
| A claim | The assumption name, within a decision | `dev-only`. |
| A piece of evidence | A source and object ids, or the file path | References only. No contents. |
| A policy | A digest of the settings and repository definitions in force | `sha256:...` |
| The code that ran | The report's schema version, the engine version, and the action's ref | See [the evidence report](@/evidence-report.md#versions). |

**Grouping.** Some decisions are aggregates: auto-dismissed alerts grouped by ecosystem and scope,
and open alerts grouped by package. An aggregate is an approximation. It is not one person's
decision, and the report marks it with `grain: aggregate`. See
[decision 10](@/design/10-auto-dismissed-grouping.md).

**Unknown history.** GitHub does not say which auto-triage rule dismissed an alert, nor always who
closed a pull request. These are reported as `rule`, `deleted` or `unknown`, and counted, not
guessed.

### Compatibility with the v1 states

Nothing changes for callers. The states, the triggers, the issue IDs and the issue titles are as
they were. The report adds fields; it does not rename or remove any.

| v1 state | Means | The cohort it can have |
|---|---|---|
| `supported` | Every named claim held, and no review is due | `supported` only |
| `review_due` | Every named claim held, but a review is due | `supported` only |
| `contradicted` | At least one claim was contradicted | any: a contradicted claim beside a missing source puts the decision in `missing_source` |
| `unknown` | No claim is named, or at least one could not be settled | any except `supported` |

A decision whose reason names no claim is `unknown` and in the cohort `no_assumption`. Human-visible
wording in issues is not changed by this decision. A change to it needs its own release note.

### Expected outcomes

This table is the labelled expectation. The test
`test_each_labelled_scenario_is_classified_as_the_rules_say` has one row for each of these, written
from this table and not from the code's output, plus a row for each disposition.

| The decision | Cohort | Claim outcome |
|---|---|---|
| names no claim | `no_assumption` | none |
| `dev-only`, and the alert's scope is `development` | `supported` | `supported_by_observation` |
| `dev-only`, and the alert's scope is `runtime` | `conflicting` | `contradicted_by_observation` |
| `not-installed`, and the graph lacks the package | `unassessable` | `insufficient_evidence` |
| `not-installed`, and the graph could not be read | `missing_source` | `source_unavailable` |
| `not-installed`, and the graph is older than `evidence-days`, or dated after the pull | `partial` | `stale_or_undated` |
| a repository control, not yet expired | `attested_only` | `attested_unverified` |
| a repository control, expired | `attested_only` | `attestation_expired` |
| a name nobody defined | `invalid` | `unknown_assumption` |
| a definition with no expiry | `invalid` | `invalid_definition` |
| `secret-inactive` on a Dependabot alert | `invalid` | `not_applicable` |

A true claim can therefore appear in the cohort `supported` while the decision still has a review
due, or an unknown authorization. Neither changes the cohort.

### Who owns what

| Issue | Owns |
|---|---|
| #56 | Predicate and resolution safety: no false `supported`, no unsafe closure |
| #66 | Reading the SBOM through GitHub's asynchronous API |
| #67 | Offline evidence, publication audiences and writes to managed issues |
| #63 | This decision: meanings, identifiers, compatibility |
| #57 | Collecting evidence and dispositions, and the per-run JSON report |
| #59 | A baseline of detection and delivery, using the report |
| #68 | A pilot, to test whether the reviews are useful |
| #64 | Conditional: typed rebuttal and applicability rules |
| #65 | Conditional: alternative justification paths |
| #60 | Conditional: durable history across runs |
| #61 | Conditional: shared-control impact, and traversal |
| #62 | Conditional: replaying historical evaluations |
| #58 | Conditional: renewals of exceptions with no support |

The conditional issues extend the pieces above. They do not create parallel versions of the
vocabulary.

### Sequence, gates and non-goals

1. #56, #66 and #67 shipped first, as v1.0.1. They did not wait for this decision.
2. This decision, and then #57, which builds the report from existing GitHub sources only.
3. #59 and #68 use the report. #68 is a pilot with owners who agree to it; without one, the result
   is "insufficient evidence", not demand.
4. The conditional issues start only if the pilot shows a distinct need.

**Not built, on purpose:** an engine that reasons over free text; a default for what counts as a
sufficient justification; a numerical confidence score; a graph or a ledger; any new service or
default permission; automatic dismissal of an alert, or approval of a risk; and any telemetry. A
result built only from GitHub never claims assurance across an organization.

### Privacy, retention and authorization

- The evidence report is written only when asked, to a local file. Nothing is uploaded.
- It holds counts, codes, object ids and times. It holds no comment text, login, URL, secret, or
  response body.
- recheck stores nothing between runs. How long a caller keeps the file, and who can read it, is
  the caller's decision. The [evidence report page](@/evidence-report.md#what-it-leaves-out) says
  what is left out.
- A recorded actor is not proof of authorization. The report says `not_assessed`. A policy that
  defines who may accept a risk is a separate decision, made only if the pilot calls for it.

## Alternatives considered

- **A full argument graph, with defeaters and justification paths, up front.** It could model
  undercutting directly. It was rejected: recheck cannot observe most of what it would model, and
  an engine over free text would claim more than the data allows. #64 and #65 keep it as an option.
- **More values for the state, such as `approved`.** It would be one field to read. It was rejected:
  it would put authorization, which is not observed, into a word callers already read as an
  outcome.
- **One numerical confidence per decision.** It would be easy to sort by. It was rejected: the
  number would hide which part is unknown, and would suggest a precision the evidence lacks.
- **Reading inference links out of the reason text.** It was rejected: a link would then come from
  parsing prose, and a wrong parse would count as support.

## Consequences

- **Good:** callers see no change. The new report is additive, and opt-in.
- **Good:** the denominators keep every decision, so a high number cannot hide the unknowns.
- **Good:** nothing that could be misread as approval is stated.
- **Bad:** there are more words to learn: disposition, claim, cohort, outcome. The
  [glossary](@/glossary.md) defines each.
- **Bad:** undercutting is named and not checked. A reader must not take a `supported` claim to mean
  its support was checked.
- **Bad:** the report does not list every alert behind a claim, only the decision's own objects.

## When to revisit

- When the pilot (#68) shows that reviewers need more than the cohorts, such as a justification
  path.
- When a source can observe deployment, such as a build or release record, and its trust boundary
  is agreed.
- If the report's meaning has to change, which needs a new `schema_version`.

## Check your understanding

1. A decision's state is `supported`. Does that mean the risk was approved?

    <details><summary>Answer</summary>

    No. It means every claim the reason names held against what was read. Authorization is
    `not_assessed`. See [Seven things kept apart](#seven-things-kept-apart).

    </details>

2. `dev-only` is named, and the dependency graph cannot be read. Is the claim contradicted?

    <details><summary>Answer</summary>

    No. A source that could not be read gives `source_unavailable`, in the cohort `missing_source`.
    It is neither supported nor contradicted. See
    [Rebuttal, undercutting, absence and review](#rebuttal-undercutting-absence-and-review).

    </details>

3. Why does the report say `grain: aggregate` for auto-dismissed alerts?

    <details><summary>Answer</summary>

    GitHub does not say which rule dismissed each alert, so recheck groups them. The group is an
    approximation, not one person's decision. See [Identifiers](#identifiers).

    </details>

## Related pages

- [The evidence report](@/evidence-report.md).
- [Assumptions and states](@/assumptions.md).
- [Limits and open questions](@/limits.md).
