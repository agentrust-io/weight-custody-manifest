"""Run the real approval script against local GitHub API fakes, never the network."""

from __future__ import annotations

import copy
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(__file__).parents[2] / ".github/workflows/require-maintainer-approval.yml"
HEAD = "a" * 40
BASE = "b" * 40
POLICY = {
    "schema": 1,
    "repository": "weight-custody-manifest",
    "maintainers": ["owner", "reviewer", "second"],
    "security_paths": [],
    "security_approvals": 1,
}

# Only the inline script under test executes. All GitHub endpoints are fakes.
HARNESS = r"""
const fs = require('node:fs');
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const result = {failed: [], info: [], error: null, policyReads: [], reviewCalls: 0};
const core = {
  info: message => result.info.push(message),
  setFailed: message => result.failed.push(message),
};
const context = {
  repo: {owner: 'test-org', repo: 'weight-custody-manifest'},
  eventName: input.event,
  payload: {pull_request: {number: 275, head: {sha: 'untrusted-payload-head'}}},
};
const apiError = status => Object.assign(new Error('fake API failure'), {status});
const github = {
  rest: {
    pulls: {
      get: async args => {
        if (args.pull_number !== 275) throw new Error('wrong PR');
        if (input.prError) throw apiError(input.prError);
        return {data: input.pr};
      },
      listReviews: 'reviews',
      listFiles: 'files',
    },
    repos: {
      getContent: async args => {
        if (args.path !== '.github/maintainers.json') throw new Error('wrong policy');
        result.policyReads.push(args.ref);
        const response = input.policyResponses?.[result.policyReads.length - 1];
        if (response?.status) throw apiError(response.status);
        if (response?.file !== undefined) return {data: response.file};
        return {data: {
          encoding: 'base64',
          content: Buffer.from(input.policyText ?? JSON.stringify(input.policy)).toString('base64'),
        }};
      },
    },
  },
  paginate: async (endpoint, args) => {
    if (args.pull_number !== 275) throw new Error('wrong PR');
    if (endpoint === 'reviews') {
      result.reviewCalls++;
      if (input.reviewError) throw apiError(input.reviewError);
      return input.reviews;
    }
    if (endpoint === 'files') return input.files;
    throw new Error('unexpected API call');
  },
};
(async () => {
  try {
    const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
    await new AsyncFunction('github', 'context', 'core', input.script)(github, context, core);
  } catch (error) {
    result.error = error.message;
  }
  process.stdout.write(JSON.stringify(result));
})().catch(error => { console.error(error); process.exitCode = 1; });
"""


@pytest.fixture
def workflow() -> dict:
    if not WORKFLOW.exists():
        pytest.skip("Repository workflow is not part of the SDK source archive")
    return yaml.load(WORKFLOW.read_text(encoding="utf-8"), Loader=yaml.BaseLoader)


def review(login: str = "reviewer", state: str = "APPROVED", head: str = HEAD,
           *, number: int = 1, kind: str = "User") -> dict:
    return {
        "id": number,
        "user": {"login": login, "type": kind},
        "state": state,
        "commit_id": head,
        "submitted_at": f"2026-12-04T10:00:{number:02d}Z",
    }


def run_gate(workflow: dict, **overrides: object) -> dict:
    node = shutil.which("node")
    if node is None:
        if os.environ.get("GITHUB_ACTIONS") == "true":
            pytest.fail("Native Node.js is required for approval-gate regression tests")
        pytest.skip("Native Node.js is not installed")
    fixture = {
        "script": workflow["jobs"]["gate"]["steps"][0]["with"]["script"],
        "event": "pull_request",
        "pr": {
            "number": 275, "user": {"login": "contributor"},
            "base": {"sha": BASE, "ref": "main"},
            "head": {"sha": HEAD}, "changed_files": 1,
        },
        "policy": copy.deepcopy(POLICY),
        "reviews": [],
        "files": [{"filename": "README.md"}],
    }
    fixture.update(overrides)
    completed = subprocess.run(
        [node, "--eval", HARNESS], input=json.dumps(fixture),
        text=True, capture_output=True, check=True, timeout=10,
    )
    return json.loads(completed.stdout)


def accepted(result: dict) -> bool:
    return result["error"] is None and not result["failed"]


def test_read_only_events_and_permission_boundary(workflow: dict) -> None:
    assert set(workflow["on"]) == {"pull_request", "pull_request_review"}
    assert workflow["on"]["pull_request"]["branches"] == ["main"]
    assert set(workflow["on"]["pull_request"]["types"]) == {
        "opened", "synchronize", "reopened",
    }
    assert set(workflow["on"]["pull_request_review"]["types"]) == {"submitted", "dismissed"}
    assert workflow["permissions"] == {"contents": "read"}
    job = workflow["jobs"]["gate"]
    assert job["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert job["if"] == "github.event.pull_request.base.ref == 'main'"
    assert len(job["steps"]) == 1
    step = job["steps"][0]
    assert step["uses"] == "actions/github-script@3a2844b7e9c422d3c10d287c895573f7108da1b3"
    assert "run" not in step
    assert "secrets." not in json.dumps(workflow)
    assert "checkout@" not in json.dumps(workflow)


@pytest.mark.parametrize("event", ["pull_request", "pull_request_review"])
def test_current_head_independent_review_passes(workflow: dict, event: str) -> None:
    result = run_gate(workflow, event=event, reviews=[review()])
    assert accepted(result)
    assert result["policyReads"] == [BASE]
    assert result["reviewCalls"] == 1


@pytest.mark.parametrize("reviews", [
    [], [review(head="c" * 40)], [review(login="stranger")],
    [review(login="contributor")], [review(kind="Bot")],
    [review(state="COMMENTED")], [review(state="CHANGES_REQUESTED")],
    [review(state="DISMISSED")],
], ids=["missing", "stale-head", "non-maintainer", "author", "bot", "comment-only", "changes-requested", "dismissed"])
def test_invalid_approvals_refused(workflow: dict, reviews: list) -> None:
    result = run_gate(workflow, reviews=reviews)
    assert not accepted(result)
    assert "found 0" in result["failed"][0]


@pytest.mark.parametrize("state,expected", [
    ("DISMISSED", False), ("CHANGES_REQUESTED", False), ("COMMENTED", True),
])
def test_latest_review_state_controls_outcome(workflow: dict, state: str, expected: bool) -> None:
    # Deliberately reverse API order to exercise timestamp ordering.
    result = run_gate(workflow, reviews=[review(state=state, number=2), review()])
    assert accepted(result) is expected


def test_base_policy_fallback_is_qualified_not_head(workflow: dict) -> None:
    result = run_gate(workflow, reviews=[review()], policyResponses=[{"status": 404}])
    assert accepted(result)
    assert result["policyReads"] == [BASE, "refs/heads/main"]


@pytest.mark.parametrize("responses", [
    [{"status": 404}, {"status": 404}], [{"status": 403}],
    [{"file": []}], [{"file": {"encoding": "utf-8", "content": "{}"}}],
])
def test_missing_or_unreadable_policy_fails_closed(workflow: dict, responses: list) -> None:
    assert not accepted(run_gate(workflow, reviews=[review()], policyResponses=responses))


@pytest.mark.parametrize("change", [
    {"maintainers": ["reviewer", "REVIEWER"]}, {"schema": 2},
    {"repository": "another-repo"}, {"security_paths": ["../private/"]},
    {"security_paths": ["secure/"], "security_approvals": 1},
])
def test_invalid_policy_fails_closed(workflow: dict, change: dict) -> None:
    policy = {**copy.deepcopy(POLICY), **change}
    assert not accepted(run_gate(workflow, policy=policy, reviews=[review()]))


def test_invalid_json_policy_fails_closed(workflow: dict) -> None:
    assert not accepted(run_gate(workflow, reviews=[review()], policyText="{bad"))


@pytest.mark.parametrize("field", ["prError", "reviewError"])
def test_api_failure_does_not_pass(workflow: dict, field: str) -> None:
    assert not accepted(run_gate(workflow, reviews=[review()], **{field: 403}))


@pytest.mark.parametrize("reviews,expected", [
    ([review()], False),
    ([review(), review(login="second", number=2)], True),
    ([review(), review(number=2)], False),
    ([review(), review(login="owner", number=2)], False),
])
def test_security_rename_needs_two_independent_current_reviews(
    workflow: dict, reviews: list, expected: bool,
) -> None:
    policy = {**copy.deepcopy(POLICY), "security_paths": ["secure/"], "security_approvals": 2}
    pr = {
        "number": 275, "user": {"login": "owner"}, "base": {"sha": BASE, "ref": "main"},
        "head": {"sha": HEAD}, "changed_files": 1,
    }
    result = run_gate(workflow, policy=policy, pr=pr, reviews=reviews,
                      files=[{"filename": "docs/moved.txt", "previous_filename": "secure/old.txt"}])
    assert accepted(result) is expected


def test_incomplete_security_file_inventory_fails_closed(workflow: dict) -> None:
    policy = {**copy.deepcopy(POLICY), "security_paths": ["secure/"], "security_approvals": 2}
    result = run_gate(workflow, policy=policy, files=[],
                      reviews=[review(), review(login="second", number=2)])
    assert not accepted(result)
    assert result["error"] == "Incomplete changed-file inventory"


def test_existing_routine_maintainer_path_preserved(workflow: dict) -> None:
    pr = {
        "number": 275, "user": {"login": "owner"}, "base": {"sha": BASE, "ref": "main"},
        "head": {"sha": HEAD}, "changed_files": 1,
    }
    result = run_gate(workflow, pr=pr)
    assert accepted(result)
    assert result["reviewCalls"] == 0
    assert any("branch rules still require independent review" in msg for msg in result["info"])
