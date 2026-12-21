"""Issue syncing, with gh faked. Run: pytest -q"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).parent))
import analyse  # noqa: E402
import issues  # noqa: E402
from sample import data  # noqa: E402

ALL = {"dependabot_alerts", "dependabot_prs", "code_scanning_alerts", "secret_scanning_alerts", "sbom"}


class FakeGh:
    def __init__(self, open_issues=()):
        self.open_issues, self.calls = list(open_issues), []

    def __call__(self, args):
        self.calls.append(args)
        return json.dumps(self.open_issues) if args[:2] == ["issue", "list"] else ""

    def did(self, verb):
        return [c for c in self.calls if c[:2] == ["issue", verb]]


def decisions():
    return analyse.analyse(data())


def issue_for(d, number, repo="owner/site", title=None):
    return {"number": number, "title": title or issues.title(d), "body": issues.body(d, repo)}


def test_opens_one_issue_per_flagged_decision():
    gh = FakeGh()
    done = issues.sync(decisions(), "owner/site", "owner/site", ALL, gh)
    assert len(done["opened"]) == 5 and len(gh.did("create")) == 5
    assert "dependabot-alert-1" not in done["opened"]   # its reason holds


def test_leaves_an_unchanged_issue_alone_and_retitles_a_changed_one():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh([issue_for(ds["dependabot-pr-10"], 1),
                 issue_for(ds["dependabot-package-npm-tar"], 2, title="[dependabot-package-npm-tar] tar: past_due")])
    done = issues.sync(list(ds.values()), "owner/site", "owner/site", ALL, gh)
    assert done["updated"] == ["dependabot-package-npm-tar"]
    assert "dependabot-pr-10" not in done["opened"] + done["updated"]
    assert gh.did("comment")[0][2] == "2"


def test_closes_an_issue_once_nothing_is_flagged():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh([issue_for(ds["dependabot-package-npm-tar"], 3)])
    d = data()
    d["dependabot_alerts"] = [a for a in d["dependabot_alerts"] if a["number"] not in (4, 7)]   # fixed since
    done = issues.sync(analyse.analyse(d), "owner/site", "owner/site", ALL, gh)
    assert done["closed"] == ["dependabot-package-npm-tar"] and gh.did("close")[0][2] == "3"


def test_never_closes_an_issue_whose_source_could_not_be_read():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh([issue_for(ds["dependabot-package-npm-tar"], 3)])
    d = data()
    d["dependabot_alerts"] = {"unavailable": "Resource not accessible by integration"}
    done = issues.sync(analyse.analyse(d), "owner/site", "owner/site", ALL - {"dependabot_alerts"}, gh)
    assert done["closed"] == []


def test_ignores_issues_about_another_repository():
    ds = {d.id: d for d in decisions()}
    gh = FakeGh([issue_for(ds["dependabot-package-npm-tar"], 4, repo="owner/other")])
    done = issues.sync(decisions(), "owner/site", "owner/tracker", ALL, gh)
    assert "dependabot-package-npm-tar" in done["opened"] and done["closed"] == []
    assert all("owner/tracker" in c for c in gh.calls)
