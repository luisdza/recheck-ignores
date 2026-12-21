# recheck-ignores

Ignored a vulnerability? Recheck the reason, not just the expiry date.

A GitHub Action pulls a repository's security data from GitHub, finds every decision not to fix
something, and opens one issue for each decision whose reason may no longer hold. A person
decides what to do. Nothing on GitHub is changed except those issues.

Python 3.9+, standard library only, and the [GitHub CLI](https://cli.github.com/).

## What it reads

From one repository, through `gh`:

- Dependabot alerts and Dependabot pull requests
- code scanning alerts
- secret scanning alerts (secret values are dropped)
- the dependency graph's SBOM, to tell which version is installed

A source that is off, or that the token may not read, is reported as unavailable and skipped.

## What counts as a decision

| Decision | Issue id | Comes from |
|---|---|---|
| Alert dismissed | `dependabot-alert-n`, `code-scanning-n` | A person dismissed it |
| Alerts left open | `dependabot-package-ECOSYSTEM-NAME`, `code-scanning-n` | Open alerts: one decision per package, since one upgrade usually fixes them all |
| Update held back | `dependabot-pr-n` | A person closed a Dependabot PR, nothing newer was merged, and the SBOM shows the old version is still installed |
| Secret not revoked | `secret-scanning-n` | An open secret alert, or one closed as anything but revoked |

## What asks for another look

| Trigger | Fires when |
|---|---|
| `review_due` | a person decided more than `--review-days` (default 90) ago |
| `no_reason` | it was dismissed or closed without a comment |
| `new_advisory` | a new advisory for the same package arrived after the decision |
| `newer_version` | Dependabot proposed a newer version after a held-back update |
| `likely_exploited` | GitHub's EPSS score for the advisory is at least `--epss` (default 0.1, a 10% chance in 30 days) |
| `past_due` | an alert has been open longer than its severity allows: critical 7 days, high 30, medium 90, low 180 |
| `secret_active` | a secret was closed without revoking it, and GitHub's validity check says it still works |
| `secret_open` | a secret scanning alert is open |

## Deploy it into a repository

Everything the target repository needs is in `dist/`, laid out as it goes there:

```
dist/.github/workflows/security-recheck.yml   the workflow
dist/.github/recheck/                          the scripts it runs
```

Copy `dist/.github` into the root of the target repository (it merges with any `.github` folder
already there), commit, and push. Nothing else in this repository is needed there.

```bash
cp -r dist/.github /path/to/target-repo/
```

To update a deployed copy, copy `dist/.github` again.

## Run it locally

```bash
gh auth login
python dist/.github/recheck/recheck.py OWNER/REPO                     # print the report
python dist/.github/recheck/recheck.py OWNER/REPO --save .data        # also keep the pull
python dist/.github/recheck/recheck.py --load .data/OWNER__REPO.json  # analyse a saved pull again
python dist/.github/recheck/recheck.py OWNER/REPO --open-issues       # sync issues, as the workflow does
```

**A saved pull describes a repository's open weaknesses.** `.data/` is git-ignored; keep it private.

## The GitHub Action

Once deployed, `.github/workflows/security-recheck.yml` runs daily and on demand (Actions → Security
recheck → Run workflow, optionally with another repository). It writes the report to the job summary,
then keeps the issues, labelled `security-recheck`, in that repository up to date:

- a new decision that needs another look opens an issue
- when its triggers change, the title is updated and a comment explains why
- once nothing is flagged (the alert was fixed, or someone made a fresh decision), the issue is closed
  with a comment
- issues from a source that could not be read in that run are left alone, so a lost permission never
  closes anything

**Which repository.** By default it checks the repository it runs in. To check another one, set the
repository variable `TARGET_REPO` to `OWNER/REPO`, or give it when running by hand.

**Which token.** The run's own token can read this repository's Dependabot alerts
(`vulnerability-alerts: read`), Dependabot pull requests, code scanning alerts (`security-events: read`)
and SBOM. GitHub does not let it read secret scanning alerts. To read those, or another repository, add a
fine-grained personal access token as the secret `SECURITY_READ_TOKEN`, with read access to:
Metadata, Contents, Pull requests, Dependabot alerts, Code scanning alerts and Secret scanning alerts.
Issues are always written with the run's own token.

**Who can see it.** The issues and the job summary are visible to anyone who can see this
repository. Do not point a public repository at a private one.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The tests run the scripts in `dist/` on a synthetic pull, with `gh` faked. This repository runs only
the tests in CI; the recheck workflow runs where it is deployed.

## Limits

- **Only `bump X from A to B` Dependabot PR titles are read.** Grouped updates are skipped.
- **Dependabot PRs are found with GitHub search, which stops at 1000 results.**
- **Without the SBOM, a held-back update that was later installed by hand still counts as held back.**
- **Open code scanning alerts count only if they have a security severity.**

## License

MIT. See [LICENSE](LICENSE).
