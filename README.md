# Recheck Ignores

Yesterday’s security exceptions deserve today’s scrutiny.

Automatically reassess dismissed and deferred security findings when risk signals change, alongside your existing GitHub security scanners.

## Quick start (5 minutes)

1. Copy [the report-only workflow](examples/security-recheck-report-only.yml) into `.github/workflows/security-recheck.yml` in the repository you want to check.
2. Commit it to the default branch. Open **Actions**, select **Security recheck (report only)**, and click **Run workflow**.
3. Open the completed run and read its job summary. Check the coverage line and **Needs another look**.
4. To enable review issues and daily scheduled runs, replace the workflow with [the issue-sync example](examples/security-recheck.yml).

The first workflow only requests repository read permissions. The second additionally requires `issues: write`. See [the installation guide](https://luisdza.github.io/recheck-ignores/guides/#add-recheck-to-a-repository) for tokens and troubleshooting.

Every security exception rests on a reason: "only used by the tests", "no fix exists", "the WAF
blocks it". Most tools ask for another look when an exception gets old. recheck asks whether its
reason is still true, on every run, using what GitHub already knows.

```text
Day 0  lodash alert dismissed: "Only used by the test suite. assumes: dev-only"
       The usual review is in 90 days.
Day 1  dev-only: supported (every alert for lodash is development-scoped)
Day 2  lodash becomes a runtime dependency
       dev-only: contradicted, so an issue opens, 88 days before the review was due
```

That example is [a test](tests/test_assumptions.py)
(`test_a_90_day_exception_is_invalidated_on_day_two`), and so is
[its sibling](tests/test_assumptions.py), where one expired compensating control flags every
decision resting on it in a single run.

**What it does.** A GitHub Action reads a repository's security data from GitHub, finds every
decision not to fix something, tests the assumptions each decision names, and keeps one issue
for each decision whose reason may no longer hold. A person decides what to do. Nothing on
GitHub is changed except those issues.

**What it is not.** It is not a vulnerability scanner: it reads the alerts GitHub's own tools
raised. It is not a GRC platform: there is no database or dashboard, and decisions stay where
they were made, in GitHub.

A composite action: Python 3.10+, standard library only, and the [GitHub CLI](https://cli.github.com/).

**Documentation:** <https://luisdza.github.io/recheck-ignores/>

## What it reads

From one repository, through `gh`:

- Dependabot alerts and Dependabot pull requests
- code scanning alerts
- secret scanning alerts (secret values are dropped)
- the dependency graph's SBOM, to tell which version is installed

A source that is off, or that the token may not read, is reported as unavailable and skipped.
The report prominently shows how many of the five sources were checked and warns when coverage
is incomplete. No flags means only that the available data met none of the review criteria;
it does not establish that the repository is safe.

## Example issue

This fictional example shows the decision, the signals that warrant review, and a link to the
original alert. The signals do not prove that the original decision was wrong.

> **minimist (CVE-2026-0002, high)** in `owner/site`
>
> ### Decision or status
>
> - Recorded by: bob, 2026-02-01
> - Recorded reason or status: dismissed as tolerable\_risk: no comment
> - Kind: risk accepted
> - State: `unknown`
>
> Name what this decision assumes in its comment, such as `assumes: dev-only`, and each run will
> test it. See the README for the assumptions recheck can test.
>
> ### Why review?
>
> - `no_reason`: dismissed without a comment
> - `review_due`: decided 120 days ago; decisions are rechecked every 90 days
> - `new_advisory`: since then: GHSA-3 (medium)
>
> These signals suggest a review; they do not prove a recorded decision is wrong.
>
> ### Next step
>
> [Review the alert](https://example.invalid/security/dependabot/2) and decide whether to fix it
> or update the recorded decision.
>
> This issue closes after a later run finds no triggers, if the source is available.
>
> ### History
>
> - 2026-06-01: `unknown`, triggered by `new_advisory`, `no_reason`, `review_due` (opened)

## What counts as a decision

| Decision | Issue id | Comes from |
|---|---|---|
| Alert dismissed | `dependabot-alert-n`, `code-scanning-n` | A person dismissed it |
| Alerts auto-dismissed | `dependabot-auto-dismissed-ECOSYSTEM-SCOPE` | A Dependabot auto-triage rule dismissed them: one decision per ecosystem and dependency scope, since GitHub does not say which rule acted |
| Alerts left open | `dependabot-package-ECOSYSTEM-NAME`, `code-scanning-n` | Open alerts: one decision per package, since one upgrade usually fixes them all |
| Update held back | `dependabot-pr-n` | A person closed a Dependabot PR, or a maintainer told Dependabot to `ignore` or `close` it; no later merged update reached its version, and the SBOM shows the old version is still installed; grouped PRs are tracked as one decision |
| Secret not revoked | `secret-scanning-n` | An open secret alert, one closed as anything but revoked, or one marked revoked that GitHub says still works |

## Name what a decision assumes

A reason in prose can only be checked for being there. Name what the decision assumes, anywhere
in the dismissal or closing comment, and each run tests it against what GitHub reports:

```text
Only used by the test suite. assumes: dev-only
```

| Assumption | Holds while | Can be named on |
|---|---|---|
| `dev-only` | every alert for the package is development-scoped; for a held-back update with no alert, Dependabot titles it `(deps-dev)` | Dependabot alerts and held-back updates |
| `not-installed` | the SBOM does not list the package | Dependabot alerts and held-back updates |
| `no-fix` | the advisory has no patched version | Dependabot alerts |
| `low-exploitation` | every EPSS score is below `--epss` | Dependabot alerts |
| `secret-inactive` | GitHub's validity check says the secret no longer works | secret scanning alerts |

Name several with commas: `assumes: dev-only, no-fix`. Dependabot alert comments are limited to
280 characters, so the names are short.

**Shared assumptions.** When many exceptions rest on one compensating control, define it once in
`.github/recheck-assumptions.json` in the repository being checked, and name it like a built-in:

```json
{
  "waf-blocks-admin": {
    "description": "The WAF blocks /admin from the internet",
    "owner": "platform-team",
    "expires": "2027-03-31"
  }
}
```

recheck cannot test a control, so each one needs an `expires` date: until then it counts as
supported, as recorded; after it, every decision that names it is `review_due` in the same run.
The report lists each shared assumption with every decision resting on it, and each issue names
the other decisions that share its assumption. A definition that is wrong, or a file that will not
parse, is reported with the reason (and the line); its assumptions are never counted as supported.

Each decision then has a state:

| State | Means |
|---|---|
| `contradicted` | the evidence disproves at least one named assumption |
| `unknown` | an assumption could not be tested, or none is named |
| `review_due` | every assumption holds, but the decision is older than `--review-days` |
| `supported` | every assumption holds |

The first state that applies, in that order, is the one shown in the report and the issue. An
assumption is never supported by evidence that could not be read, or that is older than
`--evidence-days` (default 7) when the run checks it. A saved pull checked again later is judged
as of that later day.

## Accepted risk, or not yet triaged

Two different things can need a look, and recheck keeps them apart in the report and the issues:

- **Risk accepted:** a person, or an auto-triage rule, decided not to fix it. The question is
  whether the reason still holds. Issues are labelled `recheck: risk accepted`.
- **Not yet triaged:** an alert was left open and nobody has decided about it. The question is
  what to decide. Issues are labelled `recheck: untriaged`.

Other tools already remind people about open alerts. To recheck only decisions, set the
`untriaged` input to `false`; issues for untriaged alerts then close on the next run.

## What asks for another look

| Trigger | Fires when |
|---|---|
| `review_due` | a person decided more than `--review-days` (default 90) ago |
| `no_reason` | it was dismissed or closed without a comment |
| `new_advisory` | a new advisory for the same package arrived after the decision |
| `newer_version` | a later, unmerged Dependabot PR offers the held-back version or a newer one |
| `dependabot_ignored` | a maintainer told Dependabot to ignore the update, so no newer PR will come |
| `group_details_unavailable` | a closed grouped Dependabot PR has missing or ambiguous package details |
| `auto_dismissed_severe` | an auto-triage rule dismissed a high or critical alert (a rule's age alone never flags it) |
| `elevated_exploitation_probability` | GitHub's EPSS score for the advisory is at least `--epss` (default 0.1, a 10% chance of exploitation in 30 days). EPSS is a forecast, not evidence of exploitation; this trigger was called `likely_exploited` until 2026-12 |
| `past_due` | an alert has been open longer than its severity allows: critical 7 days, high 30, medium 90, low 180 |
| `secret_active` | a secret was closed without revoking it, or marked revoked, and GitHub's validity check says it still works |
| `secret_open` | a secret scanning alert is open |
| `assumption_contradicted` | the evidence disproves an assumption the reason names |
| `assumption_unverifiable` | a named assumption is unknown, does not apply to this kind of decision, or the evidence says nothing either way |
| `evidence_unavailable` | the source a named assumption needs could not be read |
| `evidence_stale` | the evidence for a named assumption is older than `--evidence-days` |

## Use it in a repository

Copy [`examples/security-recheck.yml`](examples/security-recheck.yml) to `.github/workflows/` in the
repository to check. It runs daily and on demand, and its one step is:

```yaml
- uses: luisdza/recheck-ignores@v1
```

Keep the example's `permissions:` block: without it the run's token cannot read the alerts or write
the issues. The action needs no checkout and no setup: GitHub-hosted runners already have Python and `gh`.
It writes the report to the job summary, then keeps the issues, labelled `security-recheck`, up to date:

- a new decision that needs another look opens an issue
- when review details change, the issue is updated and a comment records the current details;
  ages and EPSS scores are kept current by editing the issue, which notifies no one, so a daily
  run does not comment just because a day passed
- each issue keeps a short history: a dated line for each change of news, giving the state, the
  triggers and what changed, such as `(was unknown; new assumption_contradicted)`; the newest 20
  lines are kept
- a second issue for the same decision, from overlapping runs, is closed as a duplicate
- once nothing is flagged (the alert was fixed, or someone made a fresh decision), the issue is closed
  with a comment
- issues from a source that could not be read in that run are left alone, so a lost permission never
  closes anything

### Inputs

| Input | Default | |
|---|---|---|
| `repo` | the repository the workflow runs in | `OWNER/REPO` to recheck |
| `read-token` | the run's token | token to read the security data with |
| `issues-repo` | the repository the workflow runs in | where to keep the issues |
| `issues-token` | the run's token | token to write the issues with |
| `open-issues` | `true` | anything else only writes the report |
| `review-days` | `90` | recheck every explicit decision after this many days |
| `epss` | `0.1` | EPSS probability of exploitation within 30 days that counts as elevated |
| `untriaged` | `true` | anything else leaves out alerts nobody has decided about |
| `evidence-days` | `7` | evidence older than this cannot support a named assumption |

The action rejects review and evidence windows that are not positive whole numbers, and EPSS values outside `0` to `1`.
It refuses private-repository issue syncs whose destination repository is public, and strips or
escapes untrusted text before placing it in issue bodies.

**Which token.** The run's own token, with the example's permissions, reads the repository's Dependabot
alerts and pull requests, code scanning alerts and SBOM. GitHub does not let it read secret scanning
alerts. To read those, or another repository, pass a fine-grained personal access token as
`read-token`, with read access to Metadata, Contents, Pull requests, Dependabot alerts, Code scanning
alerts and Secret scanning alerts.

**Who can see it.** The issues and the job summary are visible to anyone who can see the repository
the workflow runs in. Do not run it in a public repository against a private one.

## Releasing

Each release gets a permanent semantic version tag, such as `v1.0.0`. The compatible `v1` tag moves to the latest stable release. After CI passes on the merged commit, prepare release notes in [CHANGELOG.md](CHANGELOG.md) and publish the versioned GitHub release. Move `v1` only after verifying the release. Callers may pin the exact version or commit for reproducibility. See [the release guide](https://luisdza.github.io/recheck-ignores/guides/#release-a-new-version).

`.github/workflows/action.yml` runs the action against this repository on every push, report only,
so a broken `action.yml` fails here first.

## Run it locally

```bash
gh auth login
python recheck/recheck.py OWNER/REPO                       # print the report
python recheck/recheck.py OWNER/REPO --save .data          # also keep the pull
python recheck/recheck.py --load .data/OWNER__REPO.json    # analyse a saved pull again
python recheck/recheck.py OWNER/REPO --open-issues         # sync issues, as the action does
```

**A saved pull describes a repository's open weaknesses.** `.data/` is git-ignored; keep it private.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The tests run the analysis and the issue sync on a synthetic pull, with `gh` faked.

## Lint

```bash
pip install -r requirements-lint.txt
ruff check . && ruff format --check .
mypy
actionlint .github/workflows/*.yml examples/*.yml
zizmor --persona=auditor . examples/*.yml
```

The Lint workflow runs the same checks on every push and pull request:

- **ruff** with every rule on. `pyproject.toml` lists the few that are off, and why.
- **mypy** in strict mode on the scripts, and on the bodies of the tests.
- **actionlint**, which also runs shellcheck on each workflow's `run:` steps.
- **zizmor**, the strictest persona, on the workflows, `action.yml`, Dependabot's settings and
  the example. `.github/zizmor.yml` says which checks are relaxed, and why.

The linters are pinned in `requirements-lint.txt`. Dependabot checks them, the tests'
dependencies and the GitHub Actions weekly, and waits 7 days after a release before proposing
it.

## Limits

- **Dependabot PRs are parsed from single-update titles or grouped-update PR bodies.** Recognized
  group titles with missing, incomplete, or repeated package details are flagged for manual review
  when closed. Packages are matched by ecosystem (from the PR's branch name) and manifest
  directory (from its title). Saved pulls made before this lack branch names, so their packages
  are matched by name alone, and only where that name is unambiguous. Saved pulls made before
  grouped support lack PR bodies and must be pulled again for complete group details.
- **Dependabot PRs are found with GitHub search, which stops at 1000 results.** Larger histories
  are read in date windows; if they still cannot be split small enough, the source is reported
  unavailable rather than incomplete.
- **Auto-dismissed alerts are grouped by ecosystem and scope, not by rule.** GitHub's API does not
  say which auto-triage rule dismissed an alert, so two rules for the same ecosystem and scope share
  one decision.
- **Comment history has a query budget.** Closed, unmerged PRs with truncated comments or reviews are read in full, up to 50 PRs per run. Remaining truncated evidence is marked and cannot establish `no_reason`.
- **Without the SBOM, a held-back update that was later installed by hand still counts as held back.**
- **Open code scanning alerts count only if they have a security severity.**
- **`dev-only` trusts the scope GitHub gives each alert.** For a held-back update with no alert
  it falls back to Dependabot's `(deps-dev)` or `(deps)` title prefix; with neither, it is unknown.

## Security and licence

Report security vulnerabilities privately using the [security policy](SECURITY.md).
MIT. See [LICENSE](LICENSE).
