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
| Only the last 20 comments and the last 20 reviews of each pull request are read. | Each pull request costs more of GitHub's query budget for every comment read. When there are more, the reason says `closure comment evidence may be truncated`. |
| Auto-dismissed alerts are grouped by ecosystem and scope, not by rule. | GitHub's API does not say which rule dismissed an alert. See [decision 10](@/design/10-auto-dismissed-grouping.md). |
| `dev-only` on a held-back update without alerts relies on Dependabot's title prefix, `(deps-dev)` or `(deps)`. | GitHub's pull request data has no dependency scope. |
| `evidence_stale` rarely fires in a live run. | GitHub generates the SBOM when asked, and the other sources are pulled moments before the check. |
| `MEMBER` and `COLLABORATOR` comments are trusted, though Dependabot requires write access. | GitHub reports an association, not a permission. Accepted: it can only add a decision. See the [security model](@/security.md#whose-comments-are-trusted). |
| `elevated_exploitation_probability` cannot be cleared by deciding again. | It is based on the current EPSS score. A person who has seen the score and accepted it is still flagged on every run. |
| Dismissing a newer advisory does not clear `new_advisory` on an older decision. | A dismissed advisory still counts as one that arrived after the decision. Only fixing it, or deciding the older one again, clears it. |
| More than 50 search windows makes Dependabot pull requests unavailable. | Each window is a query. A history so dense that 50 windows are not enough is reported as unavailable rather than read partly. |
| A package installed without a manifest or lock file is not in the SBOM. | The SBOM is what GitHub's dependency graph found. `not-installed` is supported for such a package. |

## Not built

| What | Status |
|---|---|
| A trigger for known exploitation, such as the CISA Known Exploited Vulnerabilities catalogue | Not yet decided. EPSS is a forecast; a known-exploitation list is evidence. |
| An evidence check for each shared control, such as a test that the firewall rule exists | Not yet decided. Today, expiry is the only limit. See [decision 5](@/design/05-shared-assumptions-json-with-expiry.md). |
| Machine-readable output, such as `--json` | Not yet decided. |
| A fix for a private member's `@dependabot ignore` being invisible | Not yet decided. See [gap 1](#gap-1-a-private-member-s-dependabot-ignore) and [issue #41](https://github.com/luisdza/recheck-ignores/issues/41). |
| A fix for comments pushing the reason out of view | Not yet decided. See [gap 2](#gap-2-comments-push-the-reason-out-of-view) and [issue #42](https://github.com/luisdza/recheck-ignores/issues/42). |

### Gap 1: a private member's @dependabot ignore

**What happens:** Dependabot closes the pull request itself after `@dependabot ignore`. If the
commenter's organisation membership is private, the workflow's token sees them as `CONTRIBUTOR`.
The command is not trusted, the pull request was not closed by a person, so it is not a decision.
The update is held back, and no issue opens.

**Options:**

1. Trust a command that Dependabot acted on. If Dependabot closed the pull request after the
   command, Dependabot accepted it, which shows the commenter had write access.
2. Read organisation membership with a token that has permission to.
3. Document the limit, and ask teams to make membership public or to close such pull requests by
   hand with a reason.

**What would decide it:** whether option 1 can be made reliable from the data already read: the
close event's time and actor, and the command's time.

**Tracked in:** [issue #41](https://github.com/luisdza/recheck-ignores/issues/41).

### Gap 2: comments push the reason out of view

**What happens:** on a public repository, anyone can add 20 comments to a closed Dependabot pull
request. The decider's reason is then not among the 20 read. The decision gets `no_reason`, which
is news, so recheck posts a comment on its issue.

**Options:**

1. When comments were cut off, do not add `no_reason`; say the evidence was cut off instead.
2. Read the decider's own comments with a separate query.
3. Document the limit, and ask teams to lock the conversation on closed Dependabot pull requests.

**What would decide it:** whether a second query per held-back pull request costs too much of
GitHub's query budget in a large repository.

**Tracked in:** [issue #42](https://github.com/luisdza/recheck-ignores/issues/42).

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

A shared assumption is supported until it expires, though nothing tests it. Is that the right
word, or should there be a fifth state, such as `attested`?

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
alerts. Note that turning it off closes the untriaged issues.

### Q4. What would v2 break?

What changes would need a new major tag, and how would callers move to it?

- **Candidates:** drop the alias for `likely_exploited`; drop the fallbacks for old saved pulls;
  rename inputs; drop Python 3.10, which allows TOML.
- **How callers move:** publish `v2` alongside `v1`, keep fixing `v1` for a stated time, and say
  in the changelog what each caller must change.

**What would decide it:** the first change that cannot be made without breaking a caller. See
[decision 11](@/design/11-one-major-tag.md).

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

    `supported`, wrongly: the SBOM does not list it. See [Known limits](#known-limits).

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
