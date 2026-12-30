+++
title = "Decisions and triggers"
weight = 21

[extra]
group = "How it works"
+++

## On this page

- The six kinds of [decision](@/glossary.md#decision), and the rules that find each one.
- When a closed Dependabot pull request counts as a held-back decision, and when that hold ends.
- Every [trigger](@/glossary.md#trigger): when it fires, an example of its text, and how to
  clear it.

## Before you read

- The [glossary](@/glossary.md), for decision, trigger, [source](@/glossary.md#source) and
  [held back](@/glossary.md#held-back).
- [Architecture](@/architecture.md), for where the analysis sits in a run.

## Summary

recheck finds six kinds of decision: a dismissed alert, a group of auto-dismissed alerts, a
package with open alerts, a held-back update, a code scanning alert, and a secret scanning alert.
Each kind has a fixed ID format, so the same decision has the same ID on every run. A decision
with at least one trigger needs another look and gets an issue; a decision with none is only
listed in the report. There are 16 triggers. Each one names a fact that can be checked, such as
an age, a newer version or a contradicted assumption.

## The six kinds of decision

| Kind | ID format | Source | Decided by |
|---|---|---|---|
| Dismissed alert | `dependabot-alert-12` | Dependabot alerts | The person who dismissed it |
| Auto-dismissed alerts | `dependabot-auto-dismissed-npm-development` | Dependabot alerts | `auto-triage rule` |
| Open alerts for a package | `dependabot-package-npm-tar` | Dependabot alerts | Nobody |
| Held-back update | `dependabot-pr-10` | Dependabot pull requests | The person who closed it, or who told Dependabot to ignore or close it |
| Code scanning alert | `code-scanning-20` | Code scanning alerts | The person who dismissed it, or nobody if it is open |
| Secret scanning alert | `secret-scanning-30` | Secret scanning alerts | The person who closed it, or nobody if it is open |

A decision that nobody made is [untriaged](@/glossary.md#kind). Every other decision is
risk accepted.

### How a Dependabot alert becomes a decision

This diagram shows what each state of a Dependabot alert becomes.

```mermaid
flowchart TD
  alert([A Dependabot alert])
  state{Its state?}
  alert --> state
  state -- dismissed --> one[One decision for this alert]
  state -- auto_dismissed --> group[One decision per ecosystem and dependency scope]
  state -- open --> package[One decision per package, with all its open alerts]
  state -- fixed --> none[Not a decision]
```

The same information as a list:

1. A dismissed alert is one decision, by the person who dismissed it.
2. Auto-dismissed alerts are grouped into one decision per ecosystem and dependency scope.
3. Open alerts are grouped into one decision per package.
4. A fixed alert is not a decision.

### Dismissed alert

- **Found when:** a Dependabot alert's state is `dismissed`.
- **Reason:** `dismissed as <reason>: <comment>`, or `no comment` in place of the comment.
- **Triggers it can have:** `no_reason`, `review_due`, `new_advisory`,
  `elevated_exploitation_probability`, and the assumption triggers.
- **In the code:** `dismissed_dependabot_alerts` in `recheck/analyse.py`.

### Auto-dismissed alerts

- **Found when:** a Dependabot auto-triage rule dismissed the alert (state `auto_dismissed`).
- **Grouping:** one decision per ecosystem and dependency scope, such as npm and development.
  GitHub does not say which rule dismissed an alert, and rules filter mainly on these two things.
  The design decision is [grouped by ecosystem and scope](@/design/10-auto-dismissed-grouping.md).
- **Triggers it can have:** `auto_dismissed_severe` and `elevated_exploitation_probability`. A rule
  is a standing decision that is never made again, so it never gets `review_due`.
- **In the code:** `auto_dismissed_dependabot_alerts` in `recheck/analyse.py`.

### Open alerts for a package

- **Found when:** a package has at least one open Dependabot alert.
- **Reason:** what stands between the alerts and a fix. For example, `open; pull request #11 would
  fix it`, or `open; no fixed version is published`.
- **Triggers it can have:** `past_due` and `elevated_exploitation_probability`.
- **In the code:** `open_dependabot_alerts` in `recheck/analyse.py`.

### Held-back update

- **Found when:** a Dependabot pull request was closed without merging, by a person or because of a
  trusted `@dependabot` command, and nothing since shows the update was made. The full rules are in
  [Held-back updates in full](#held-back-updates-in-full).
- **Reason:** the decider's own words, with bare `@dependabot` commands removed. When the comment
  holding the command in force has words besides the command, those words are the reason, so a later
  remark such as `Tracking in #88` does not replace them. Otherwise it is the decider's last
  comment with words in it; for a pull request a person closed, always their last such comment.
  Without one, it is the command, or `closed without a comment`. recheck may add a note in
  brackets after the reason, such as `(Dependabot told to ignore it, so no newer pull request will
  come)`; `assumes:` is read from the decider's words only, so a declaration that ends the comment
  is not run into the note.
- **To change the reason** after a command: post the command again with the new reason in the same
  comment. That records the decision again.
- **Triggers it can have:** `no_reason`, `review_due`, `dependabot_ignored`,
  `group_details_unavailable`, `newer_version`, `new_advisory`, and the assumption triggers.
- **In the code:** `held_back_updates` and `held_back_decision` in `recheck/analyse.py`.

#### An ignore or close command Dependabot did not obey

- **Found when:** a Dependabot pull request is still open more than an hour after a trusted comment
  told Dependabot to ignore the update or close the pull request, and no later command withdrew
  it. Dependabot closes the pull request when it acts on such a command, so the hold the comment
  records is not in force. Nothing else would show it, because an open pull request is not a
  held-back update.
- **ID:** the held-back update's own, such as `dependabot-pr-40`, so the same issue carries on once
  Dependabot closes the pull request.
- **Reason:** as for a held-back update, from the words beside the command.
- **Triggers it can have:** `command_not_obeyed`, always; `no_reason`; and the assumption triggers.
- **Why Dependabot may not obey:** GitHub does not document where in a comment a command may go, or
  who may give one. Put the command on the comment's first line and the reason below it, and give
  it from an account with write access to the repository.
- **In the code:** `_unobeyed_command` and `unobeyed_command_decision` in `recheck/analyse.py`.

### Code scanning alert

- **Found when:** the alert was dismissed, or it is open and has a security severity. An open alert
  without a security severity, such as a code-quality rule, is not a decision.
- **Triggers it can have:** for a dismissed alert, `no_reason` and `review_due`; for an open one,
  `past_due`.
- **In the code:** `code_scanning` in `recheck/analyse.py`.

### Secret scanning alert

- **Found when:** the alert is open; or it was closed for a reason other than `revoked`; or it was
  marked `revoked` but GitHub's validity check says the secret still works.
- **Not a decision:** an alert marked `revoked` that GitHub does not report as active.
- **Triggers it can have:** for an open alert, `secret_open`, always. For a closed one,
  `secret_active`, and, unless it was marked `revoked`, `no_reason` and `review_due`.
- **In the code:** `secret_scanning` in `recheck/analyse.py`.

## Held-back updates in full

### Is a closed pull request a held-back decision?

This diagram shows how one closed Dependabot pull request is judged.

```mermaid
flowchart TD
  merged{Merged?}
  person{Closed by a person?}
  command{"Trusted @dependabot ignore or close?"}
  newest[The newest for its package]
  later{Proof a later one reached it?}
  sbom{SBOM shows it installed?}
  decision>Held-back decision]
  none[Not a decision]
  merged -- yes --> none
  merged -- no --> person
  person -- yes --> newest
  person -- no --> command
  command -- no --> none
  command -- yes --> newest
  newest --> later
  later -- yes --> none
  later -- no --> sbom
  sbom -- yes --> none
  sbom -- no --> decision
```

The same information as a list:

1. A pull request that was merged is not a decision.
2. A pull request closed by a person is held back. So is one closed by Dependabot, if a trusted
   comment told Dependabot to ignore the update or to close the pull request.
3. For each package, only the newest held-back pull request counts. An older one is superseded.
4. The hold has ended if a later pull request was merged at or past the held version, or if a later
   pull request updates from the held version, which shows it was installed.
5. The hold has also ended if the [SBOM](@/glossary.md#sbom) shows the held version, or a later
   one, installed.
6. Otherwise, it is a held-back decision.

### The details behind each step

- **Who counts as "a person":** any closer that GitHub does not mark as a bot, including a deleted
  account. A deleted account is recorded as `a deleted account`.
- **Trusted comments:** a comment counts if its author is not a bot and GitHub reports their
  association as `OWNER`, `MEMBER` or `COLLABORATOR`. The [security model](@/security.md) explains
  this, and the one exception for the person who closed the pull request.
- **Directives:** `@dependabot ignore` is tracked for each target, so `@dependabot unignore lodash`
  ends only the ignore on lodash. `@dependabot unignore *` ends them all.
  `@dependabot reopen` cancels an earlier `@dependabot close` and `@dependabot ignore this`; it does
  not end an ignore of a named dependency in a grouped pull request. Two forms end nothing, so the
  ignore stays and stays visible: an unignore with a condition, such as
  `@dependabot unignore lodash 4.x`, which lifts only part of an ignore that recheck cannot tell
  apart; and a bare `@dependabot unignore`, which GitHub does not document as a command.
- **Unignores on other pull requests:** GitHub documents `@dependabot unignore <dependency>` only
  among its commands for grouped updates, where it "closes the current pull request, clears all
  `ignore` conditions stored for the dependency, then opens a new pull request". It does not
  document whether the command works on a pull request for a single update, or whether it reaches
  an ignore given on a different pull request. recheck assumes both, and so applies an unignore only
  with evidence that Dependabot obeyed it: Dependabot closed the pull request it was posted on within
  an hour of it. Both
  pull requests must also have the same ecosystem, directory and target branch, the comment must
  be trusted, and the unignore must come after the ignore. A grouped pull request with no directory
  in its title, a pull request without a target branch, or an ignore with no time is not matched.
- **Grouped pull requests closed by Dependabot** after `@dependabot ignore <dependency>` hold back
  only the dependencies still ignored. A person closing the group, `@dependabot close`, or
  `@dependabot ignore this` holds back every dependency in it.
- **An earlier ignore outlives a later, lower closure.** If `@dependabot ignore this major version`
  held back 3.0.0, and a later pull request for 2.0.0 is closed, both are held back: the closure
  at 2.0.0 does not reach 3.0.0. Only an ignore of that package counts: a grouped pull request's
  `@dependabot ignore tar` keeps tar held, not the other packages in the group.
- **Packages are matched by ecosystem, directory and name,** so `lodash` in `/` and `lodash` in
  `/web` are different packages.
- **Grouped pull requests** update several packages. recheck reads each package from the
  `Updates x from a to b` lines in the body, and skips lines inside code fences and `<details>`
  blocks, which quote release notes. One grouped pull request is one decision. It stays a decision
  until every package in it is no longer held back.
- **Versions that cannot be compared,** such as commit SHAs or `1.0.Final`, must match exactly to
  end a hold. The order in which pull requests arrive proves nothing: after
  `@dependabot ignore this major version`, Dependabot goes on to propose lower versions. The
  design decision is [a hold ends only on proof](@/design/07-hold-ends-on-proof.md).
- **Reopening ends a hold.** GitHub documents that `@dependabot ignore this major version` holds
  "unless you reopen the pull request". Reopen it in GitHub, and it is open, so it is not a
  held-back update. If Dependabot had obeyed the ignore before the reopen, the ignore is not
  reported as `command_not_obeyed`: recheck reads when Dependabot last closed the pull request, and
  counts only commands given after that. Or comment `@dependabot reopen`: like an unignore, a
  trusted one counts only with evidence that Dependabot obeyed it, that is, the pull request is
  open now, or was last closed after the command, which it could be only once reopened. A reopen
  command on a pull request still closed since before it ends nothing.
- **Comment history:** the initial query reads the last 20 comments and reviews. Up to 50 closed, unmerged pull requests with incomplete history are then read in full. If history remains incomplete, the reason includes `(closure comment evidence may be truncated; verify on GitHub)` and missing rationale does not trigger `no_reason`.

### Retiring a removed dependency

A project can drop a dependency altogether, such as in a rewrite. Nothing then proves the held
version was reached, so the hold would last for ever. To retire it, comment on the closed pull
request with `recheck: removed` on a line of its own, and say why:

```text
recheck: removed
Dropped in the rewrite.
```

recheck retires the decision only if all of these are true:

- **A trusted person said so.** The same people are trusted as for a reason: see
  [whose comments are trusted](@/security.md#whose-comments-are-trusted).
- **The comment gives a reason,** on the same line or another.
- **The [SBOM](@/glossary.md#sbom) is readable and fresh,** and lists none of the packages still
  held, at any version. For an action, any action in the same repository counts as listed.
- **The dependency graph reads the ecosystem:** GitHub Actions, Cargo, Composer, Go, Maven, npm,
  NuGet, pip, pub, RubyGems or Swift. Absence means nothing for any other, or for a pull request
  whose ecosystem recheck cannot tell.
- **For a grouped pull request,** every package in it could be read.

A retired decision has no triggers. The report lists it under **Retired: dependency removed**, and
its open issue is closed with the reason. Nothing is stored: each run checks again, so the decision
returns if a package is listed again, the SBOM cannot be read, or the comment is deleted. When a
statement is not accepted, the decision's reason says why in brackets. A `recheck: removed` comment
is never taken as the reason for holding the update back.

The graph lists what GitHub found in the repository's manifests, which may not be everything that is
deployed. So the SBOM alone never retires a decision: a person has to say the dependency is gone.

## Every trigger

Each trigger below has the same five parts. The example texts are what the code produces for the
sample data in `tests/sample.py`.

### review_due

- **Fires when:** someone recorded the decision more than `review-days` ago (default 90 days).
  Untriaged decisions and auto-dismissed groups never get it this way. It also fires when a
  [shared assumption](@/assumptions.md#shared-assumptions) the decision names has expired.
- **Example:** `decided 120 days ago; decisions are rechecked every 90 days`
- **To clear it:** record the decision again, such as by dismissing the alert again with a comment.
  For an expired shared assumption, confirm it still holds and move its `expires` date.
- **In the code:** `Rules.review_due` in `recheck/analyse.py`, and `check_shared` in
  `recheck/assumptions.py`.

### no_reason

- **Fires when:** the decision was recorded without a comment.
- **Example:** `dismissed without a comment`, or `closed without a comment`.
- **To clear it:** record the decision again with a comment. For a held-back update, the person who
  closed the pull request adds a comment saying why.
- **In the code:** `Rules.no_reason` in `recheck/analyse.py`.

### new_advisory

- **Fires when:** an advisory for the same package and ecosystem arrived after the decision.
- **Example:** `since then: GHSA-3 (medium)`
- **To clear it:** fix the newer advisory, or record the decision again so that it is newer than
  the advisory. Dismissing only the newer advisory does not clear it: a dismissed advisory still
  counts.
- **In the code:** `Rules.new_advisory` in `recheck/analyse.py`.

### elevated_exploitation_probability

- **Fires when:** an alert behind the decision has an [EPSS](@/glossary.md#epss) probability at or
  above the `epss` setting (default 0.1, which is 10%).
- **Example:** `GHSA-4: EPSS 42% chance of exploitation in 30 days`
- **To clear it:** fix the alert. The trigger is based on the current EPSS score, so recording the
  decision again does not clear it. It also clears if the score falls below the setting.
- **In the code:** `Rules.elevated_exploitation_probability` in `recheck/analyse.py`.

### past_due

- **Fires when:** an alert nobody decided about has been open longer than its severity's limit:
  critical 7 days, high 30, medium 90, low 180.
- **Example:** `GHSA-4 is critical and open 20 days; the limit is 7`
- **To clear it:** fix the alert, or dismiss it with a reason, which makes it a dismissed alert.
- **In the code:** `Rules.past_due` in `recheck/analyse.py`.

### auto_dismissed_severe

- **Fires when:** an auto-triage rule dismissed at least one high or critical alert.
- **Example:** `1 high or critical alert auto-dismissed, e.g. GHSA-9; confirm the rule still applies`
- **To clear it:** fix the alert; or dismiss it yourself, with a reason, which makes it a dismissed
  alert; or change the rule so that it does not dismiss high or critical alerts.
- **In the code:** `auto_dismissed_dependabot_alerts` in `recheck/analyse.py`.

### dependabot_ignored

- **Fires when:** a trusted comment told Dependabot to ignore the update, and no later
  `@dependabot unignore` ended it. Dependabot then proposes no newer pull request, so
  `newer_version` can never fire for this package.
- **Example:** `Dependabot was told to ignore future updates (@dependabot ignore this major version)`
- **To clear it:** reopen the pull request, which GitHub documents lifts the ignore; see
  [Reopening ends a hold](#the-details-behind-each-step). Or comment
  `@dependabot unignore <dependency>`, or `@dependabot unignore *`. On a
  later Dependabot pull request in the same ecosystem, directory and branch, it counts once
  Dependabot closes that pull request. GitHub documents the unignore only for grouped updates, so
  check that Dependabot closed the pull request. Or upgrade to the held version yourself: GitHub
  documents that this ends an `ignore this major version`, and recheck ends the hold once a later
  pull request or the SBOM shows the version installed. The trigger stays while the ignore is in
  force, by design.
- **In the code:** `held_back_decision` in `recheck/analyse.py`.

### command_not_obeyed

- **Fires when:** a Dependabot pull request is still open more than an hour after a trusted comment
  told Dependabot to ignore the update or close the pull request. See
  [An ignore or close command Dependabot did not obey](#an-ignore-or-close-command-dependabot-did-not-obey).
- **Example:** `@dependabot ignore this major version was posted 2026-05-31 22:00 UTC, but
  Dependabot has not closed the pull request, so the update is not held back`
- **To clear it:** give the command again in a new comment, on its first line, from an account
  with write access; once Dependabot closes the pull request, the decision becomes a held-back
  update. Or withdraw it with `@dependabot unignore <dependency>`, or merge or close the pull
  request.
- **In the code:** `unobeyed_command_decision` in `recheck/analyse.py`.

### group_details_unavailable

- **Fires when:** a held-back grouped pull request's body could not be read for every package,
  such as when it says `with 3 updates` but only 2 `Updates` lines can be read.
- **Example:** `some grouped update details could not be reliably assessed; review the pull request`
- **To clear it:** review the pull request on GitHub. The trigger stays while the pull request is
  closed and unmerged, because recheck cannot tell which packages it held back.
- **In the code:** `held_back_decision` and `held_packages` in `recheck/analyse.py`.

### newer_version

- **Fires when:** Dependabot opened a pull request after the decision that offers the held version
  or a later one. A version that cannot be compared, such as a commit SHA, counts as later.
- **Example:** `Dependabot #11 proposes 6.1.0`
- **To clear it:** close the newer pull request with a comment saying why, which makes it the
  decision on record; or merge it, which ends the hold.
- **In the code:** `held_back_decision` and `_proposes_newer` in `recheck/analyse.py`.

### secret_open

- **Fires when:** a secret scanning alert is open. Every open secret alert is flagged.
- **Example:** `open 3 days; GitHub says it is active`
- **To clear it:** revoke the secret and close the alert as `revoked`, or close it with a reason.
- **In the code:** `secret_scanning` in `recheck/analyse.py`.

### secret_active

- **Fires when:** a closed secret alert's secret still works, according to GitHub's validity check.
- **Example:** `closed without revoking, and GitHub says it still works`, or
  `marked revoked, but GitHub says it still works`.
- **To clear it:** revoke the secret, so that GitHub's check reports it as inactive.
- **In the code:** `secret_scanning` in `recheck/analyse.py`.

### assumption_contradicted

- **Fires when:** the evidence shows that an assumption the reason names is false.
- **Example:** `dev-only: lodash is a runtime dependency (GHSA-1)`
- **To clear it:** fix the finding, or record the decision again with a reason that is true.
- **In the code:** `check_one` in `recheck/assumptions.py`. The
  [assumptions page](@/assumptions.md) has the rules for each assumption.

### assumption_unverifiable

- **Fires when:** a named assumption cannot be tested. It is not a known name, it is defined wrongly
  in the shared-assumptions file, it does not apply to this kind of decision, or its evidence is
  missing, such as an alert with no EPSS score.
- **Example:** `dev-only: cannot be tested for a code scanning alert`
- **To clear it:** name an assumption that applies, or correct its definition.
- **In the code:** `check_one` and `check_shared` in `recheck/assumptions.py`.

### evidence_unavailable

- **Fires when:** the source an assumption needs could not be read in this run.
- **Example:** `not-installed: the dependency graph (SBOM) could not be read (Dependency graph is not enabled)`
- **To clear it:** give the read token access to that source, or turn the source on.
- **In the code:** `_stale` in `recheck/assumptions.py`.

### evidence_stale

- **Fires when:** the evidence an assumption needs is older than `evidence-days` (default 7 days).
- **Example:** `not-installed: the dependency graph (SBOM) is 12 days old; evidence older than 7 days is not trusted`
- **To clear it:** run recheck again with fresh data, rather than a saved pull.
- **In the code:** `_stale` in `recheck/assumptions.py`.

## Check your understanding

1. A closed Dependabot pull request was closed by Dependabot itself, with no comments. Is it a
   held-back decision?

    <details><summary>Answer</summary>

    No. It was not closed by a person, and no trusted comment told Dependabot to ignore or close
    it, so it was superseded rather than held back. See
    [Is a closed pull request a held-back decision?](#is-a-closed-pull-request-a-held-back-decision)
    and the `vite` pull request in `tests/sample.py`, which is not a decision in
    [`test_finds_every_decision_and_only_decisions`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

2. An alert was dismissed with a good reason 10 days ago, and its EPSS score is now 25%. Which
   trigger fires, and does dismissing it again clear it?

    <details><summary>Answer</summary>

    `elevated_exploitation_probability`, because 25% is at or above the default 10%. Dismissing it
    again does not clear it, because the trigger reads the current score. See
    [elevated_exploitation_probability](#elevated-exploitation-probability).

    </details>

3. A package was held back at 3.0.0. Later, a pull request to 1.5.0 is merged. Does the hold end?

    <details><summary>Answer</summary>

    No. A hold ends only when a later merged version is at or past the held one, and 1.5.0 is
    lower than 3.0.0. See [The details behind each step](#the-details-behind-each-step) and
    [`test_a_lower_unparseable_version_merged_later_does_not_end_the_hold`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_analyse.py).

    </details>

4. Why does an auto-dismissed group never get `review_due`?

    <details><summary>Answer</summary>

    An auto-triage rule is a standing decision that is never made again, so its age says nothing.
    It is flagged only for what it dismissed. See [Auto-dismissed alerts](#auto-dismissed-alerts).

    </details>

## Related pages

- [Assumptions and states](@/assumptions.md), for the assumption triggers.
- [The issue lifecycle](@/issue-lifecycle.md), for what happens once a decision is flagged.
- [Worked examples](@/examples.md), to see these rules applied.
