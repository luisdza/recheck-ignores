+++
title = "Limits and open questions"
weight = 31

[extra]
group = "Thinking it through"
+++

## On this page

- What recheck does imperfectly, and why each limit exists.
- What is not built, including two gaps found while writing these docs.
- Design questions that are still open, each with its options and what would decide it.

## Before you read

- [Assumptions and states](@/assumptions.md).
- [Security model](@/security.md).

## Summary

recheck can only judge what GitHub reports, and some of what GitHub reports is incomplete, such as
which auto-triage rule dismissed an alert. Each limit below says why it exists. Two gaps found while
writing these docs let a decision be missed or wrongly flagged, and are not fixed yet. The open
questions are decisions not yet made; each lists its options and what would settle it.

## Known limits

| Limit | Why it exists |
|---|---|
| The initial query reads 20 comments and reviews, with full follow-up reads for up to 50 closed, unmerged PRs. | Remaining incomplete histories are marked and do not establish `no_reason`. |
| An ignore or close command is seen as not obeyed only an hour after it was given, and only on an open pull request. | GitHub does not document how soon Dependabot acts, where in a comment a command may go, or who may give one. An hour is the window recheck already uses for Dependabot acting on a command. |
| An unignore on another pull request is applied only within a known scope (same ecosystem, directory and target branch, with a dated ignore), and only once Dependabot has closed the pull request it was posted on. | GitHub documents the unignore only among its commands for grouped updates. It does not document whether it works on a single-update pull request, whether it reaches ignores given on other pull requests, or who may give one. Dependabot closing the pull request is the evidence it obeyed. Without it, the ignore stays flagged. A conditional unignore, such as `unignore tar 4.x`, and a bare `unignore`, are not applied at all. |
| Auto-dismissed alerts are grouped by ecosystem and scope, not by rule. | GitHub's API does not say which rule dismissed an alert. See [decision 10](@/design/10-auto-dismissed-grouping.md). |
| `dev-only` on a held-back update without alerts relies on Dependabot's title prefix, `(deps-dev)` or `(deps)`. | GitHub's pull request data has no dependency scope. |
| `evidence_stale` rarely fires in a live run. | GitHub generates the SBOM when asked, and the other sources are pulled moments before the check. |
| `MEMBER` and `COLLABORATOR` comments are trusted, though Dependabot requires write access. | GitHub reports an association, not a permission. Accepted: it can only add a decision. See the [security model](@/security.md#whose-comments-are-trusted). |
| `elevated_exploitation_probability` cannot be cleared by deciding again. | It is based on the current EPSS score. A person who has seen the score and accepted it is still flagged on every run. |
| Dismissing a newer advisory does not clear `new_advisory` on an older decision. | A dismissed advisory still counts as one that arrived after the decision. Only fixing it, or deciding the older one again, clears it. |
| More than 50 search windows makes Dependabot pull requests unavailable. | Each window is a query. A history so dense that 50 windows are not enough is reported as unavailable rather than read partly. |
| A claim that the evidence report calls `supported` is supported by what GitHub reported, not by the deployed system. | recheck reads GitHub only. A result built only from GitHub never claims assurance across an organization. |
| The evidence report lists a decision's own objects, not every alert that matched a package. | A package-level decision is built from many alerts; its references name only the objects the decision is made from. |
| A cut-off closing comment can turn a valid claim into `invalid_declaration`. | When comments are cut off, recheck appends a note to the reason with no sentence end, and the `assumes:` text then runs on into it. The result is conservative: the claim is never counted as supported. |
| A package installed without a manifest or lock file is not in the SBOM. | The SBOM is what GitHub's dependency graph found. `not-installed` remains unknown for such a package. |

## Not built

| What | Status |
|---|---|
| A trigger for known exploitation, such as the CISA Known Exploited Vulnerabilities catalogue | Not yet decided. EPSS is a forecast; a known-exploitation list is evidence. |
| An evidence check for each shared control, such as a test that the firewall rule exists | Not yet decided. Today, the definition is an unverified attestation with an expiry. See [decision 5](@/design/05-shared-assumptions-json-with-expiry.md). |
| Machine-readable output, such as `--json` | Partly built: the opt-in [evidence report](@/evidence-report.md) is a versioned JSON file. The printed report has no JSON form. |
| Evidence about a deployment, or a check of who may accept a risk | Not built, on purpose. recheck reads only GitHub, so the evidence report says `not_assessed` for authorization. See [decision 12](@/design/12-evidence-claim-review-model.md). |
| A fix for a private member's `@dependabot ignore` being invisible | Mitigated. See [gap 1](#gap-1-a-private-member-s-dependabot-ignore) and [issue #41](https://github.com/luisdza/recheck-ignores/issues/41). |
| A fix for comments pushing the reason out of view | Mitigated. See [gap 2](#gap-2-comments-push-the-reason-out-of-view) and [issue #42](https://github.com/luisdza/recheck-ignores/issues/42). |

### Gap 1: a private member's @dependabot ignore

A potential ignore or close command is counted when a non-bot comment precedes a Dependabot closure by at most one hour. Timing alone cannot establish authorship or permissions, so untrusted rationale is excluded. Commands outside the window can still be missed. See [issue #41](https://github.com/luisdza/recheck-ignores/issues/41).

### Gap 2: comments push the reason out of view

Closed, unmerged pull requests with truncated history receive follow-up reads, up to 50 per run. If the history remains incomplete, recheck marks the gap without claiming the reason is absent. See [issue #42](https://github.com/luisdza/recheck-ignores/issues/42).

## Open questions

These are questions to think through. The [self-test page](@/self-test.md#test-your-thinking)
links here.

### Q1. Age-based review of supported decisions

Should a decision whose assumptions are all supported still become `review_due` after 90 days?

- **Yes, as today:** an assumption list can be incomplete, so a person looks again anyway.
- **No:** the assumptions are tested on every run, which is what the age stood in for.
- **Longer:** keep the review, with a longer period for supported decisions.

**What would decide it:** how often a supported decision, when reviewed, turns out to rest on
something its assumptions did not name.

### Q2. Is an untested control "supported"?

A shared assumption is unknown with an attested or expired description. Should a later schema expose a distinct `attested` state?

- **Keep `supported`:** a person recorded it, with an owner and an expiry.
- **Add `attested`:** a reader can tell "tested and true" from "recorded as true".
- **Treat it as `unknown`:** honest, but every decision resting on a control would be flagged on
  every run.

**What would decide it:** whether readers take `supported` to mean "tested".

### Q3. Should untriaged alerts be left out by default?

Other tools already remind people about open alerts. Should the `untriaged` input default to off?

- **On, as today:** recheck's report covers everything that is not fixed.
- **Off:** recheck covers only decisions someone made, which is what it is for.
- **On for critical alerts only.**

**What would decide it:** whether teams using recheck already have another reminder for open
alerts. Turning it off leaves existing reviews unresolved unless positive closure evidence exists.

### Q4. What would v2 break?

What changes would need a new major tag, and how would callers move to it?

- **Candidates:** drop the alias for `likely_exploited`; drop the fallbacks for old saved pulls;
  rename inputs; drop Python 3.10, which allows TOML.
- **How callers move:** publish `v2.0.0`, keep fixing the newest `v1` release for a stated time,
  and say in the changelog what each caller must change. Dependabot proposes `v2.0.0` like any
  other release, and its pull request is where each caller reads what to change.

**What would decide it:** the first change that cannot be made without breaking a caller. See
[decision 13](@/design/13-exact-version-tags.md).

### Q5. Should a seen EPSS score be acknowledgeable?

`elevated_exploitation_probability` fires on every run while the score is high, even after a person
decides again knowing the score.

- **Keep as is:** a high score is a reason to fix, not to decide again.
- **Acknowledge:** a decision made after the score crossed the threshold is not flagged again until
  the score rises further.

**What would decide it:** whether teams fix, or keep re-deciding, alerts with a high score.

## Check your understanding

1. Why does recheck not tell you which auto-triage rule dismissed an alert?

    <details><summary>Answer</summary>

    GitHub's API does not say. See [Known limits](#known-limits) and
    [decision 10](@/design/10-auto-dismissed-grouping.md).

    </details>

2. A package is installed by a script, not from a lock file, and a dismissal says
   `assumes: not-installed`. What does recheck find?

    <details><summary>Answer</summary>

    `unknown`: graph absence cannot establish runtime absence. See [Known limits](#known-limits).

    </details>

3. Someone floods a closed Dependabot pull request with 20 comments. What do the issue's
   subscribers see?

    <details><summary>Answer</summary>

    A comment on the issue, because `no_reason` is new, and the reason becomes
    `closed without a comment`. See
    [Gap 2](#gap-2-comments-push-the-reason-out-of-view).

    </details>

## Related pages

- [Security model](@/security.md#gaps-not-yet-fixed).
- [Design decisions](@/design/_index.md).
- [Test your understanding](@/self-test.md).
