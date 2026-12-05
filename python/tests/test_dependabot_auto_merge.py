"""Exercise the workflow's real shell gate without contacting GitHub."""

from __future__ import annotations

import json
import os
import shlex
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

WORKFLOW = Path(__file__).parents[2] / ".github/workflows/dependabot-auto-merge.yml"
pytestmark = pytest.mark.skipif(
    not WORKFLOW.is_file(), reason="workflow shell tests require repository-only GitHub workflow assets"
)


def _native_bash() -> str:
    if os.name == "nt":
        # Never resolve Windows' system32/bash.exe WSL launcher through PATH.
        candidates = ("C:/Program Files/Git/bin/bash.exe",
                      "C:/Program Files (x86)/Git/bin/bash.exe")
        bash = next((path for path in candidates if Path(path).is_file()), None)
    else:
        bash = shutil.which("bash")
    if not bash:
        pytest.skip("native Bash is absent; Windows requires an explicit Git for Windows installation")
    return bash


@pytest.mark.parametrize(
    ("metadata", "allowed"),
    [
        ([{"updateType": "version-update:semver-patch"}], True),
        ([{"updateType": "version-update:semver-minor"}], True),
        ([{"updateType": "version-update:semver-major"}], False),
        (
            [
                {"updateType": "version-update:semver-minor"},
                {"updateType": "version-update:semver-patch"},
            ],
            True,
        ),
        (
            [
                {"updateType": "version-update:semver-patch"},
                {"updateType": "version-update:semver-major"},
            ],
            False,
        ),
        ([{"updateType": "version-update:semver-patch"}, {}], False),
        ([{"updateType": None}], False),
        ([{"updateType": "unknown"}], False),
        ([], False),
        ({"updateType": "version-update:semver-patch"}, False),
        (None, False),
        ("not metadata", False),
    ],
)
def test_only_fully_classified_minor_patch_groups_queue(
    tmp_path: Path, metadata: object, allowed: bool
) -> None:
    _run_gate(tmp_path, json.dumps(metadata), allowed)


def test_malformed_metadata_never_queues(tmp_path: Path) -> None:
    _run_gate(tmp_path, "{invalid", False)


def _run_gate(tmp_path: Path, metadata: str, allowed: bool) -> None:
    bash = _native_bash()
    # Noninteractive Bash reads BASH_ENV even with --noprofile/--norc.
    clean_env = dict(os.environ)
    clean_env.pop("BASH_ENV", None)
    clean_env.pop("ENV", None)
    probe = subprocess.run(
        [bash, "--noprofile", "--norc", "-c", "command -v jq"],
        env=clean_env, capture_output=True, text=True, timeout=10,
    )
    if probe.returncode:
        pytest.skip("jq is unavailable to native Bash; shell-gate tests were not executed")
    workflow = yaml.safe_load(WORKFLOW.read_text())
    step = workflow["jobs"]["enable"]["steps"][-1]
    gh = tmp_path / "gh"
    output = tmp_path / "gh-args"
    gh.write_text('#!/bin/sh\nprintf "%s\\n" "$@" > "$AUDIT_GH_ARGS"\n', newline="\n")
    gh.chmod(0o755)
    head = "a" * 40
    url = "https://github.com/example/repo/pull/1"
    env = {
        **clean_env,
        "AUDIT_GH_ARGS": output.as_posix(),
        "UPDATED_DEPENDENCIES": metadata,
        "PR_HEAD_SHA": head,
        "PR_URL": url,
        "GH_TOKEN": "unused-local-test-token",
    }
    # Prepend after Git Bash has translated Windows PATH. Refuse to run the
    # workflow unless resolution is exactly our inert gh stub, never a real gh.
    stub_directory = shlex.quote(tmp_path.as_posix())
    audit_conversion = ""
    if os.name == "nt":
        stub_directory = '\"$(cygpath -u ' + stub_directory + ')\"'
        audit_conversion = 'export AUDIT_GH_ARGS="$(cygpath -u "$AUDIT_GH_ARGS")"\n'
    guard = ('test_stub_dir=' + stub_directory + '\n'
             'export PATH="$test_stub_dir:$PATH"\n'
             'if [ "$(command -v gh)" != "$test_stub_dir/gh" ]; then\n'
             '  echo "Refusing a shell gate without the local gh test stub" >&2\n'
             '  exit 99\n'
             'fi\n')
    subprocess.run(
        [bash, "--noprofile", "--norc", "-e", "-o", "pipefail", "-c",
         guard + audit_conversion + step["run"]],
        env=env,
        check=True,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert output.exists() is allowed
    if allowed:
        assert output.read_text().splitlines() == [
            "pr",
            "merge",
            "--auto",
            "--squash",
            "--match-head-commit",
            head,
            url,
        ]


def test_workflow_keeps_event_and_permission_boundaries() -> None:
    # BaseLoader retains YAML's literal "on" key instead of YAML 1.1's boolean.
    workflow = yaml.load(WORKFLOW.read_text(), Loader=yaml.BaseLoader)
    assert set(workflow["on"]) == {"pull_request"}
    assert set(workflow["on"]["pull_request"]["types"]) == {
        "opened",
        "reopened",
        "synchronize",
    }
    job = workflow["jobs"]["enable"]
    assert "user.login == 'dependabot[bot]'" in job["if"]
    assert "head.repo.full_name == github.repository" in job["if"]
    assert job["permissions"] == {"contents": "write", "pull-requests": "write"}
    metadata = job["steps"][0]
    assert metadata["uses"].startswith("dependabot/fetch-metadata@")
    assert "skip-verification" not in metadata.get("with", {})
    assert "skip-commit-verification" not in metadata.get("with", {})
    assert all("checkout@" not in step.get("uses", "") for step in job["steps"])
