+++
title = "How-to guides"
weight = 11

[extra]
group = "Using it"
+++

## On this page

- Add recheck to a repository, with its permissions, inputs and first run.
- Name assumptions in a dismissal, and define a shared assumption.
- Use a separate read token and issues token.
- Pin the action with a lock file, and move the pin after `v1` moves.
- Release a new version, and run recheck locally on a saved pull.
- Write an evidence report.

## Before you read

- The home page's [idea](@/_index.md#the-idea), for what recheck is for.
- The [glossary](@/glossary.md), for [decision](@/glossary.md#decision),
  [trigger](@/glossary.md#trigger) and [assumption](@/glossary.md#assumption).

## Summary

Each guide below is a numbered procedure, with the expected result after each step. Each guide
ends with what was checked: **Verified** means the steps were followed and the results matched;
**Not verified** says what would verify it. When a step does not give the expected result, see
[Troubleshooting](@/troubleshooting.md).

## Add recheck to a repository

Start with the [report-only workflow](https://github.com/luisdza/recheck-ignores/blob/main/examples/security-recheck-report-only.yml). Copy it into `.github/workflows/security-recheck.yml`, commit it, and run it from the Actions tab. Read the job summary and check coverage before enabling writes. The report-only workflow needs `contents`, `pull-requests`, `vulnerability-alerts` and `security-events` at read access. Issue sync adds `issues: write`.

The following steps set up a daily run that keeps issues in the same repository.

1. Copy
   [`examples/security-recheck.yml`](https://github.com/luisdza/recheck-ignores/blob/main/examples/security-recheck.yml)
   to `.github/workflows/security-recheck.yml` in the repository to check. Expected result: a new
   workflow file, with one step, `uses: luisdza/recheck-ignores@v1`.
2. Keep its `permissions:` block as it is. Expected result: the job asks for `contents: read`,
   `pull-requests: read`, `vulnerability-alerts: read`, `security-events: read` and
   `issues: write`, and nothing else.
3. Commit the file to the default branch. Expected result: the workflow appears under the
   repository's **Actions** tab, as **Security recheck**.
4. Start it once by hand: **Actions**, **Security recheck**, **Run workflow**. Expected result: the
   run passes.
5. Open the run's job summary. Expected result: the report, which starts with
   `## Security recheck: OWNER/REPO` and a coverage line such as
   `**Coverage: 4 of 5 sources checked.**`. Secret scanning alerts show as unavailable, because
   the run's own token cannot read them; the
   [token guide](#use-a-separate-read-token-and-issues-token) fixes that. Code scanning alerts also
   show as unavailable if code scanning is not turned on.
6. Open the repository's issues, filtered by the label `security-recheck`. Expected result: one
   issue for each decision the report lists under **Needs another look**, and no others.

After this, the workflow runs daily at 05:17 UTC. The
[issue lifecycle](@/issue-lifecycle.md) explains what each run does to the issues.

### Inputs

Every input is optional. Set them under `with:` in the workflow step.

| Input | Default | What it does |
|---|---|---|
| `repo` | the repository the workflow runs in | `OWNER/REPO` to recheck |
| `read-token` | the run's own token | the token to read the security data with |
| `issues-repo` | the repository the workflow runs in | where to keep the issues |
| `issues-token` | the run's own token | the token to open, edit and close issues with |
| `open-issues` | `true` | any other value only writes the report |
| `review-days` | `90` | recheck every decision someone made after this many days |
| `epss` | `0.1` | the EPSS probability, from 0 to 1, that counts as elevated |
| `untriaged` | `true` | any other value leaves out alerts nobody has decided about |
| `evidence-days` | `7` | evidence older than this many days cannot support an assumption |
| `evidence-report` | _(off)_ | a file path: also write the [evidence report](@/evidence-report.md) there |

The action rejects `review-days` and `evidence-days` that are not positive whole numbers, and an
`epss` outside 0 to 1. The docs build checks that this table names every input in `action.yml`.

**Verified:** this repository runs the action from its own code on every push, report only.
**Verified on an external repository:** the [report-only run](https://github.com/luisdza/recheck-ignores-integration/actions/runs/50827949619)
reported one synthetic dismissed finding with four sources available and opened no issues.
The [issue-sync run](https://github.com/luisdza/recheck-ignores-integration/actions/runs/50828058604)
created [one review issue](https://github.com/luisdza/recheck-ignores-integration/issues/1).
A [repeat run](https://github.com/luisdza/recheck-ignores-integration/actions/runs/50828232830) created no duplicates,
a [changed assumption](https://github.com/luisdza/recheck-ignores-integration/actions/runs/50828564833) updated the same issue,
and a [corrected dismissal](https://github.com/luisdza/recheck-ignores-integration/actions/runs/50828835281) closed it.
The fixture used a pinned release-candidate commit and synthetic data.

## Name assumptions in a dismissal

This guide makes a dismissal testable. The alert in the example is fictional.

1. Open the Dependabot alert, and choose **Dismiss alert**. Expected result: a list of reasons, and
   a comment box.
2. Choose the reason, such as **Vulnerable code is not actually used**, and write a comment that
   ends with the assumptions it rests on, such as
   `Only used by the test suite. assumes: dev-only`. Expected result: the comment fits in 280
   characters, the limit GitHub sets for dismissal comments.
3. Dismiss the alert, then run the workflow. Expected result: the report's **Every decision not to
   fix** table lists the alert with the state `supported`, if every alert for the package is
   development-scoped.

The names recheck can test are on the [assumptions page](@/assumptions.md#the-built-in-assumptions).
Name several with commas: `assumes: dev-only, no-fix`. For a held-back update, put the same text
in the comment you close the pull request with.

### Define a shared assumption

Use a shared assumption when many decisions rest on one control that recheck cannot read, such as
a firewall rule.

1. Create `.github/recheck-assumptions.json` in the repository being checked:

   ```json
   {
     "waf-blocks-admin": {
       "description": "The WAF blocks /admin from the internet",
       "owner": "platform",
       "expires": "2027-03-31"
     }
   }
   ```

   Expected result: one entry, with a name of lowercase letters, digits and hyphens, a
   `description`, and an `expires` date as `YYYY-MM-DD`.
2. Commit it to the default branch. Expected result: the file is on the default branch, which is
   where recheck reads it.
3. Name it in a dismissal: `Behind the WAF. assumes: waf-blocks-admin`. Then run the workflow.
   Expected result: the report has a **Shared assumptions** table, with `waf-blocks-admin`, the
   status `attested (unverified)`, and the decisions resting on it.
4. Before the `expires` date, confirm the control still holds, and move the date. Expected result:
   the recorded attestation still needs verification. If the date passes first, every decision that names it gets
   `review_due` in the same run, as [Example 2](@/examples.md#example-2-a-shared-control-expires)
   shows.

**Verified:** by tests:
[`test_assumptions_are_read_from_anywhere_in_the_reason`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py)
and
[`test_a_shared_assumption_is_attested_until_it_expires`](https://github.com/luisdza/recheck-ignores/blob/main/tests/test_assumptions.py).
**Not verified:** on a live repository. Dismissing one alert this way on a test repository would
verify it.

## Use a separate read token and issues token

The run's own token cannot read secret scanning alerts, or any other repository. This guide adds a
read token for those.

1. Create a fine-grained personal access token, with access to the repository to check only, and
   read access to Metadata, Contents, Pull requests, Dependabot alerts, Code scanning alerts and
   Secret scanning alerts. Expected result: a token that can read, and cannot write.
2. Save it in the workflow's repository as an Actions secret, such as `SECURITY_READ_TOKEN`.
   Expected result: the secret is listed under **Settings**, **Secrets and variables**,
   **Actions**.
3. Pass it to the action:

   {% raw %}
   ```yaml
   - uses: luisdza/recheck-ignores@v1
     with:
       read-token: ${{ secrets.SECURITY_READ_TOKEN }}
   ```
   {% endraw %}

   Expected result: the issues are still written with the run's own token, the default for
   `issues-token`.
4. Run the workflow. Expected result: secret scanning alerts are no longer listed as unavailable
   in the coverage table.

Run the workflow in the repository being checked. Cross-repository workflow logs and issue publication are refused until audience equivalence can be verified. The [security model](@/security.md) explains why.

**Not verified:** with a new token. Following these steps once on a test repository would verify
them.

## Pin the action with a lock file

A tag such as `v1` can be moved to other code. A lock file records the commit `v1` pointed to, so
the code that runs only changes in a pull request. This guide uses the `gh actions-lock` extension
for the GitHub CLI.

1. In the calling repository, run `gh actions-lock`. Expected result: `✓ All N workflows valid`.
   This checks that each action has an entry in `.github/workflows/actions.lock`. It does not
   check whether a tag has moved since.
2. After `v1` moves, run
   `gh actions-lock --relock .github/workflows/security-recheck.yml`. Expected result: in
   `actions.lock`, the line for `luisdza/recheck-ignores@v1` changes to the new commit. Pins for
   other workflows do not change, because only this workflow was named.
3. Commit the changed `actions.lock` on a branch, and open a pull request. Expected result: a
   one-line change.
4. Merge it, then run the security recheck workflow by hand. Expected result: the run passes,
   using the commit now in `actions.lock`.

**Verified:** these steps were followed on a real repository when `v1` moved on 2026-12-21.

## Release a new version

This guide is for the maintainer of recheck-ignores. Callers pin the major tag `v1`, so a release
moves it after publishing a permanent semantic version tag.

1. Merge the change into `main`, with CI passing. Expected result: the Tests, Lint and Action
   workflows pass on `main`.
2. Choose a new semantic version (for example, `v1.0.0` for the first stable release), prepare release notes and publish a GitHub release for the tested commit. Never move the version tag. Then move `v1` to that same commit, as an annotated tag:

   ```bash
   git fetch origin --tags --force
   git tag -fa v1 -m "v1" origin/main
   git push --force origin v1
   ```

   Expected result: `git ls-remote origin 'refs/tags/v1*'` shows `refs/tags/v1^{}` at the same
   commit as `origin/main`.
3. In `CHANGELOG.md`, rename **Unreleased** to `YYYY-MM-DD: v1 at COMMIT`, with the commit from
   step 2, and add a new empty **Unreleased** section above it. Merge that in a pull request.
   Expected result: `v1` is unchanged, because the changelog is not part of the action.
4. Tell callers that pin `v1` with a lock file to relock, as in
   [Pin the action with a lock file](#pin-the-action-with-a-lock-file). Expected result: callers
   without a lock file run the new version on their next run, with no change.

**Warning:** moving `v1` changes the code every caller without a lock file runs, on their next
run. A breaking change needs a new major tag, such as `v2`. The reasons are in
[decision 11](@/design/11-one-major-tag.md).

**Verified:** these steps were followed for each release on 2026-12-21.

### Roll back a release

If a release causes a regression, notify callers in the changelog and identify the last verified
compatible commit. Move only the moving `v1` tag back to that commit using the same annotated tag
procedure above. Existing exact-version tags stay fixed. Run the report-only example with the
restored tag, verify coverage and check issue sync on the integration fixture. Publish a new patch
release once the regression is fixed. Users who pin a commit or version choose when to switch.

## Run it locally on a saved pull

A saved pull lets you run the analysis again, change a setting, and compare, without asking GitHub
each time.

1. Sign in to the GitHub CLI: `gh auth login`. Expected result: `gh auth status` shows you are
   signed in.
2. From the top folder of a clone of recheck-ignores, pull and save:
   `python recheck/recheck.py OWNER/REPO --save .data`. Expected result: a first line,
   `saved -> .data/OWNER__REPO.json`, then the report, which starts with
   `## Security recheck: OWNER/REPO`.
3. Analyse the saved pull again: `python recheck/recheck.py --load .data/OWNER__REPO.json`.
   Expected result: the same report, without the `saved ->` line, and without asking GitHub.
4. Change a setting, such as `--review-days 30`, and run step 3 again. Expected result: decisions
   older than 30 days now have `review_due`.

Give either `OWNER/REPO` or `--load`, not both: with both, it stops with
`give OWNER/REPO or --load, not both`. A saved pull checked on a later day is judged as of that
day, so evidence in it can become stale.

**Warning:** a saved pull describes a repository's open weaknesses. `.data/` is ignored by git;
keep it private, and do not attach it to an issue.

**Verified:** steps 2 and 3 were followed on 2026-12-21 against this repository. The reloaded
report matched the first one, apart from the `saved ->` line.

## Write an evidence report

The [evidence report](@/evidence-report.md) is a local JSON file of counts and codes. It does not
change the report or the issues.

1. Pick a path, such as `recheck-evidence.json`. Expected result: nothing is written until you ask.
2. In a workflow, set it under `with:`: `evidence-report: recheck-evidence.json`. On the command
   line, add `--evidence-report recheck-evidence.json`. Expected result: after the report, the run
   prints `Wrote the evidence report (schema 1) to this runner.`
3. Open the file. Expected result: `coverage.in_scope` is the number of decisions in the report,
   and `authorization` is `not_assessed` in every decision.
4. To keep it from a workflow, add an upload step for that path. Expected result: the file is an
   artifact, readable by anyone who can read the workflow's runs.

**Warning:** the file lists a repository's open weaknesses by package and number. Decide who may
read it before you upload it, and do not attach it to an issue.

## Check your understanding

1. You run `gh actions-lock` after `v1` moved, and it says all workflows are valid. Does the
   workflow now run the new code?

    <details><summary>Answer</summary>

    No. Without `--relock`, it only checks that each action has an entry; the entry still names
    the old commit. See [Pin the action with a lock file](#pin-the-action-with-a-lock-file).

    </details>

2. A dismissal comment says `Not used in production. assumes: dev-only, waf-blocks-admin`, but
   the repository has no `.github/recheck-assumptions.json`. What does recheck report?

    <details><summary>Answer</summary>

    `dev-only` is tested as usual. `waf-blocks-admin` is unknown, with `assumption_unverifiable`,
    because it is not defined. So the state is `unknown`, unless `dev-only` is contradicted. See
    [What a shared assumption's result is](@/assumptions.md#what-a-shared-assumption-s-result-is).

    </details>

3. Why does the default setup report secret scanning as unavailable?

    <details><summary>Answer</summary>

    GitHub does not let the run's own token read secret scanning alerts. A fine-grained personal
    access token can. See
    [Use a separate read token and issues token](#use-a-separate-read-token-and-issues-token).

    </details>

## Related pages

- [Troubleshooting](@/troubleshooting.md).
- [The issue lifecycle](@/issue-lifecycle.md).
- [Security model](@/security.md), for what each token can do.
