+++
title = "The evidence report"
weight = 26

[extra]
group = "How it works"
+++

## On this page

- How to produce the report, and what it is for.
- Every field in it, and every value a classification can take.
- How to read the coverage numbers, and what they do not mean.
- What it leaves out, and how it is versioned.

## Before you read

- [Decisions and triggers](@/decisions-and-triggers.md) and
  [Assumptions and states](@/assumptions.md).
- [Decision 12](@/design/12-evidence-claim-review-model.md), for why the report keeps seven things
  apart.

## Summary

The evidence report is a JSON file that says, for one run, what was read, how each
[decision](@/glossary.md#decision) was classified, and how much of it could be assessed. It is
off by default, written to a local file, and holds counts, codes and object ids, with no comment
text, login or secret. It does not change the report, the issues, or any state. It says
`not_assessed` for authorization every time, because recheck cannot observe it.

## Producing it

1. Ask for it. On the command line, add `--evidence-report PATH`. In a workflow, set the action's
   `evidence-report` input to a file path, such as `recheck-evidence.json`. Expected result: the run
   prints `Wrote the evidence report (schema 1) to this runner.` after the report.
2. Open the file. Expected result: JSON with the top-level fields below, with sorted keys.
3. Keep it or discard it. Expected result: nothing else in the run reads it, and the action
   uploads nothing. To keep a workflow's file, upload it as an artifact yourself.

**Warning:** the file describes a repository's open weaknesses, as a saved pull does. A workflow in
a public repository never reports on a private one, but an artifact you upload is readable by
anyone who can read the workflow's runs. Choose who can see it.

The same pull always gives the same file, apart from `run_at`. A saved pull checked again later is
judged as of that later day, as it is in the report.

## What it holds

### Top-level fields

| Field | What it holds |
|---|---|
| `schema_version` | The version of this layout, as text. `"1"` today. |
| `generated_by` | The engine version, and the action's ref if it ran as an action. |
| `run` | When the run happened, and when the data was pulled. |
| `repository` | The repository's name, its numeric id, and whether it is private. |
| `sources` | How each of the six sources was read: its status, its size, and when it was generated. |
| `policy` | The settings and definitions in force, with a digest of them. |
| `coverage` | Counts and denominators, below. |
| `decisions` | One record for each decision. |
| `interpretation` | Sentences saying what the report does not establish. |

Below are the `sources` and `policy` fields for a pull that has one repository control defined.
They are generated from the code.

<!-- generated: ev1-header -->
```json
{
  "policy": {
    "digest": "sha256:42ea9fa550ace6ba292fc8bc8715c4f23ab46acc7cf8fc2cef3b6fac4fb093a0",
    "epss": 0.1,
    "evidence_days": 7,
    "review_days": 90,
    "untriaged": true
  },
  "sources": {
    "code_scanning_alerts": {
      "count": 2,
      "status": "read"
    },
    "dependabot_alerts": {
      "count": 7,
      "status": "read"
    },
    "dependabot_prs": {
      "count": 6,
      "status": "read"
    },
    "sbom": {
      "count": 2,
      "generated_at": "2026-06-01T00:00:00+00:00",
      "status": "read"
    },
    "secret_scanning_alerts": {
      "count": 2,
      "status": "read"
    },
    "shared_assumptions": {
      "count": null,
      "present": true,
      "status": "read"
    }
  }
}
```

A source's `status` is `read`, `unavailable` (GitHub refused it) or `not_in_pull` (an old saved pull
lacks it). The reason GitHub gave for a refusal is not in the report; the human report has it. A
source that could be read only in part is `unavailable`, never a short count: recheck does not report
a partial read as a complete one. `generated_at` is when GitHub made the dependency graph, which can
differ from when it was retrieved; it is `null` when GitHub did not say, and is not made up.

### Decision fields

| Field | What it holds |
|---|---|
| `id` | The decision's stable ID, the one its issue is matched by. |
| `source` | The source it came from, such as `dependabot_alerts`. |
| `grain` | `object` for one source record, `aggregate` for a group. |
| `disposition` | What GitHub records was done: a [disposition](#dispositions). |
| `kind` | `risk_accepted`, or `untriaged`. |
| `actor` | Who recorded it, without a login: `person`, `rule`, `deleted`, `unknown` or `none`. |
| `authorization` | Always `not_assessed`. |
| `decided_at` | When it was decided, or when the alert was opened if that is all GitHub gave. |
| `field_presence` | Whether GitHub gave the actor, the time, and a reason recheck could classify. |
| `source_objects` | The records it is made of: a type and a native number. |
| `packages` | The ecosystem and name of each package, so the same name in two ecosystems stays two. |
| `state` | The v1 state: `supported`, `contradicted`, `unknown` or `review_due`. |
| `review_reasons` | The names of the triggers that fired. |
| `cohort` | How much of its claims could be assessed: a [cohort](#cohorts). |
| `claims` | One entry for each claim the reason made. |

One decision, from a dismissal that names `dev-only`:

<!-- generated: ev1-decision -->
```json
{
  "actor": "person",
  "authorization": "not_assessed",
  "claims": [
    {
      "basis": "observed",
      "evidence_is": "the dependency scope GitHub records on an alert, or Dependabot's title",
      "kind": "builtin",
      "name": "dev-only",
      "observed_at": "2026-06-01T00:00:00+00:00",
      "outcome": "supported_by_observation",
      "references": [
        {
          "ids": [
            1
          ],
          "source": "dependabot_alerts"
        }
      ],
      "status": "supported"
    }
  ],
  "cohort": "supported",
  "decided_at": "2026-05-02T00:00:00+00:00",
  "disposition": "not_applicable",
  "field_presence": {
    "actor": true,
    "classification": true,
    "time": true
  },
  "grain": "object",
  "id": "dependabot-alert-1",
  "kind": "risk_accepted",
  "packages": [],
  "review_reasons": [],
  "source": "dependabot_alerts",
  "source_objects": [
    {
      "id": 1,
      "type": "dependabot_alert"
    }
  ],
  "state": "supported"
}
```

### Claim fields

| Field | What it holds |
|---|---|
| `name` | The assumption's name, such as `dev-only`. |
| `kind` | `builtin`, `repository` (defined in the repository's file), or `declaration`. |
| `outcome` | Why it came out as it did: a [claim outcome](#claim-outcomes). |
| `status` | The v1 result of the check: `supported`, `contradicted` or `unknown`. |
| `basis` | How the evidence relates to the claim: `observed`, `indirect`, `attested` or `absent`. |
| `evidence_is` | What the evidence is, in words, so that it is never mistaken for runtime assurance. |
| `observed_at` | When the evidence was observed, or `null` when it is not known. |
| `references` | Where the evidence is: a source and object ids, or the repository file's path. |

`basis` is `observed` when the value was read from a record, `indirect` when it was inferred, such as
from Dependabot's pull request title, `attested` when it is the repository's own word, and `absent`
when there was nothing to read.

## Dispositions

A disposition is what GitHub records was done with a finding. It is not a judgement of whether it
was right.

| Disposition | Means |
|---|---|
| `recorded_acceptance` | someone recorded that the risk is tolerated or will not be fixed |
| `not_applicable` | someone recorded that it is a false positive, unused, or only in tests |
| `deferred` | someone put the fix off, or held a dependency update back |
| `automated` | an auto-triage rule dismissed it, and GitHub does not say which rule |
| `claimed_remediated` | someone recorded that it was fixed or revoked |
| `untriaged` | nobody has recorded anything about it |
| `unclassified` | a disposition recheck has no mapping for |

The mapping from GitHub's closing reasons is fixed. For Dependabot alerts: `tolerable_risk` is
`recorded_acceptance`; `not_used` and `inaccurate` are `not_applicable`; `no_bandwidth` and
`fix_started` are `deferred`. A held-back update is `deferred`. A reason GitHub adds later is
`unclassified` until it is mapped, and is counted as such.

## Cohorts

A decision is in the first cohort below, in this order, that any of its claims falls in. The order
puts the least assessable first, so a decision is never counted as better assessed than its worst
claim.

| Cohort | Means |
|---|---|
| `no_assumption` | the reason names no claim to test |
| `missing_source` | a source a claim needs could not be read |
| `invalid` | a claim is malformed, unknown, or cannot apply to this kind of decision |
| `partial` | the evidence is incomplete, stale, in the future, or undated |
| `unassessable` | the evidence was read and is current, and does not settle a claim |
| `attested_only` | a claim rests on the repository's own word, which recheck cannot test |
| `conflicting` | current evidence contradicts a claim |
| `supported` | current, applicable evidence supports every claim |

## Claim outcomes

| Outcome | Means |
|---|---|
| `supported_by_observation` | current, applicable evidence read from GitHub supports the claim |
| `contradicted_by_observation` | current, applicable evidence read from GitHub contradicts it |
| `insufficient_evidence` | the source was read and is current, but does not establish the claim |
| `source_unavailable` | the source the check needs could not be read in this run |
| `stale_or_undated` | the evidence is older than allowed, in the future, or has no date |
| `attested_unverified` | a repository definition says so; recheck cannot test it |
| `attestation_expired` | a repository definition says so, and its expiry has passed |
| `invalid_definition` | the repository's definition of the assumption is wrong |
| `unknown_assumption` | the name is neither built in nor defined by the repository |
| `not_applicable` | the assumption cannot be tested for this kind of decision |
| `invalid_declaration` | the `assumes:` text is malformed or truncated |
| `incomplete_declaration` | the rationale may have been cut off, so a claim may be missing |

## Reading the coverage numbers

`coverage` counts every decision once in each of three partitions: by disposition, by cohort, and
by the outcome of each claim. No decision is dropped for being unknown, so each partition adds up
to `in_scope`, and the claim outcomes add up to the number of claims.

<!-- generated: ev1-coverage -->
```json
{
  "actor_unknown": 0,
  "aggregates": 3,
  "assessable": 2,
  "assessable_ratio": 0.2222,
  "by_cohort": {
    "attested_only": 1,
    "conflicting": 1,
    "invalid": 0,
    "missing_source": 0,
    "no_assumption": 6,
    "partial": 0,
    "supported": 1,
    "unassessable": 0
  },
  "by_disposition": {
    "automated": 1,
    "claimed_remediated": 0,
    "deferred": 1,
    "not_applicable": 3,
    "recorded_acceptance": 1,
    "unclassified": 0,
    "untriaged": 3
  },
  "claims_by_outcome": {
    "attestation_expired": 0,
    "attested_unverified": 1,
    "contradicted_by_observation": 1,
    "incomplete_declaration": 0,
    "insufficient_evidence": 0,
    "invalid_declaration": 0,
    "invalid_definition": 0,
    "not_applicable": 0,
    "source_unavailable": 0,
    "stale_or_undated": 0,
    "supported_by_observation": 1,
    "unknown_assumption": 0
  },
  "in_scope": 9
}
```

- `in_scope` is every decision in the run. If `--skip-untriaged` was set, untriaged alerts are not
  in it, and `policy.untriaged` says `false`.
- `assessable` is the decisions in the cohorts `supported` and `conflicting`: the evidence was
  enough to judge every claim. It counts a decision whose claim was **contradicted**, because
  recheck could tell. It is a measure of how much could be judged, not of how much is right.
- `assessable_ratio` is `assessable` over `in_scope`, or `null` when there are no decisions.
- `actor_unknown` counts decisions whose actor is `unknown` or `deleted`. `aggregates` counts
  decisions that are groups, not one source record.

**What the numbers do not say.** A decision in `supported` has claims that held against what GitHub
reported. That is not a verified risk decision, and not evidence about what is deployed. A low
ratio is usually a sign that few reasons name a claim, not that the decisions are wrong.

## What it leaves out

The report holds no comment text, no logins, no URLs, no alert titles, no secret values, and no
response bodies. It names a repository, package names and native numbers, which a person who can
read the repository can already see. A claim's evidence is a reference, never a copy. For an
organization's own use only: the file is not meant to be published.

## Versions

- `schema_version` changes when a field is renamed, removed or given a new meaning. New fields are
  added without changing it, so a reader should ignore a field it does not know.
- `generated_by.engine_version` is the version of the command-line tool, `recheck.py`. It is not the
  release tag. The tag, such as `v1`, is the action's release, and moves with each release.
- `generated_by.action_ref` is the tag or commit the caller used when the action ran, and `null`
  when run from the command line.
- `policy.digest` is a hash of the settings and the repository's assumption definitions. Two
  reports with the same digest were made under the same rules.

## Check your understanding

1. A report says `assessable_ratio: 0.5`. Are half of the decisions correct?

    <details><summary>Answer</summary>

    No. Half could be judged: the evidence was enough to say whether each claim held. Some of those
    judgements are that a claim was contradicted. See
    [Reading the coverage numbers](#reading-the-coverage-numbers).

    </details>

2. A decision has one supported claim and one claim whose source could not be read. Which cohort is
   it in?

    <details><summary>Answer</summary>

    `missing_source`. A decision is in the least assessable cohort any claim falls in. See
    [Cohorts](#cohorts).

    </details>

3. Why does the report not say who dismissed an alert?

    <details><summary>Answer</summary>

    It is minimized. It says whether the actor was a person, a rule, a deleted account or unknown,
    which is what coverage needs, and leaves out the login. See
    [What it leaves out](#what-it-leaves-out).

    </details>

## Related pages

- [Decision 12: evidence, claims and review are kept apart](@/design/12-evidence-claim-review-model.md).
- [Assumptions and states](@/assumptions.md).
- [How-to guides](@/guides.md#write-an-evidence-report).
