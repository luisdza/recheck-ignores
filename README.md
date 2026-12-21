# recheck-ignores

Ignored a vulnerability? Recheck the reason, not just the expiry date.

A GitHub Action pulls a repository's security data from GitHub, finds every decision not to fix
something, and opens one issue for each decision whose reason may no longer hold. A person
decides what to do. Nothing on GitHub is changed except those issues.

A composite action: Python 3.10+, standard library only, and the [GitHub CLI](https://cli.github.com/).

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
- when its triggers change, the title is updated and a comment explains why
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
| `epss` | `0.1` | EPSS probability that counts as likely exploitation |

The action rejects negative or non-numeric review windows and EPSS values outside `0` to `1`.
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

Callers use a tag. After a change is merged, move the major tag:

```bash
git tag -f v1 && git push -f origin v1     # or create v1.1.0 and v1 for a release
```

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

Dependabot checks GitHub Actions and the development dependencies weekly. Its Python updates
may raise the minimum pytest version; CI checks compatibility with the supported Python versions.

## Limits

- **Only `bump X from A to B` Dependabot PR titles are read.** Grouped updates are skipped.
- **Dependabot PRs are found with GitHub search, which stops at 1000 results.**
- **Without the SBOM, a held-back update that was later installed by hand still counts as held back.**
- **Open code scanning alerts count only if they have a security severity.**

## License

MIT. See [LICENSE](LICENSE).
