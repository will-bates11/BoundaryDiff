"""The CI templates in examples/ci, run on local repositories.

The scripts are taken from the templates as they are, with the variables that
the service sets for the event. What the services themselves do, such as which
commit they check out, is not covered here.
"""

import os
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).parents[1]
CI = ROOT / "examples" / "ci"
POLICY = (ROOT / "examples" / "policy.yaml").read_text(encoding="utf-8")
WEAK = "rules:\n  - type: max_total_risk_score\n    threshold: 9999\n"
ZERO = "0" * 40

pytestmark = pytest.mark.skipif(
    os.name == "nt" or not shutil.which("bash") or not shutil.which("git"),
    reason="the templates run in a POSIX shell with git",
)


def service(name, kind="ClusterIP"):
    return (
        "apiVersion: v1\nkind: Service\n"
        f"metadata: {{name: {name}, namespace: shop}}\n"
        f"spec: {{type: {kind}, selector: {{app: {name}}}, ports: [{{port: 80}}]}}\n"
    )


class Repo:
    def __init__(self, path):
        self.path = path
        path.mkdir()
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.name", "Test")
        self.git("config", "user.email", "test@example.test")

    def git(self, *arguments):
        return subprocess.run(
            ["git", *arguments],
            cwd=self.path,
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()

    def commit(self, files):
        for name, text in files.items():
            (self.path / name).write_text(text, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "change")
        return self.git("rev-parse", "HEAD")

    def branch(self, name, start="HEAD"):
        self.git("checkout", "-q", "-b", name, start)


class Result:
    def __init__(self, repo, code, output):
        self.code = code
        self.output = output
        found = repo.path / "artifacts"
        self.artifacts = (
            {item.name for item in found.iterdir() if item.is_file()}
            if (found.exists())
            else set()
        )


def run(repo, script, variables, tools):
    environment = {
        name: value
        for name, value in os.environ.items()
        if not name.startswith(("CI_", "GITHUB_"))
    }
    environment.update(variables, PATH=f"{tools}{os.pathsep}{os.environ['PATH']}")
    done = subprocess.run(
        ["bash", "--noprofile", "--norc", "-eo", "pipefail", "-c", script],
        cwd=repo.path,
        env=environment,
        capture_output=True,
        text=True,
    )
    return done.returncode, done.stdout + done.stderr


class GitHub:
    """A pull request runs on the merge of its head into the base branch."""

    def __init__(self, tools, scratch):
        self.tools = tools
        self.scratch = scratch
        self.job = yaml.safe_load(
            (CI / "github-action.yml").read_text(encoding="utf-8")
        )["jobs"]["boundary-scan"]

    def _run(self, repo, event, sha, before=""):
        stored = self.scratch / "github_env"
        stored.write_text("", encoding="utf-8")
        variables = {
            "GITHUB_EVENT_NAME": event,
            "GITHUB_SHA": sha,
            "GITHUB_ENV": str(stored),
            "RUNNER_TEMP": str(self.scratch),
        }
        for name, value in self.job["env"].items():
            assert value == "${{ github.event.before }}" or "${{" not in value
            variables[name] = before if "${{" in value else value
        code, output = 0, ""
        for step in self.job["steps"]:
            if "run" not in step or "pip install" in step["run"]:
                continue
            lines = stored.read_text(encoding="utf-8").splitlines()
            variables.update(line.split("=", 1) for line in lines)
            code, text = run(repo, step["run"], variables, self.tools)
            output += text
            if code:
                break
        return Result(repo, code, output)

    def request(self, repo, head):
        repo.git("checkout", "-q", "--detach", "main")
        repo.git("merge", "-q", "--no-ff", "--no-edit", head)
        return self._run(repo, "pull_request", repo.git("rev-parse", "HEAD"))

    def push(self, repo, before, sha):
        return self._run(repo, "push", sha, before)


class GitLab:
    """A merge request runs on its head, and names the merge base."""

    def __init__(self, tools, scratch):
        self.tools = tools
        self.scratch = scratch
        self.job = yaml.safe_load((CI / "gitlab-ci.yml").read_text(encoding="utf-8"))[
            "boundary_scan"
        ]

    def _run(self, repo, sha, variables):
        # The runner clones the project, so branches are found at origin alone.
        clone = Repo.__new__(Repo)
        clone.path = self.scratch / "clone"
        shutil.rmtree(clone.path, ignore_errors=True)
        subprocess.run(
            ["git", "clone", "-q", str(repo.path), str(clone.path)], check=True
        )
        clone.git("checkout", "-q", "--detach", sha)
        for name in clone.git("branch", "--format=%(refname:short)").splitlines():
            if not name.startswith("("):
                clone.git("branch", "-q", "-D", name)
        script = [line for line in self.job["script"] if "pip install" not in line]
        fixed = {
            **self.job["variables"],
            "CI_COMMIT_SHA": sha,
            "CI_PROJECT_ID": "7",
            "CI_DEFAULT_BRANCH": "main",
        }
        code, output = run(clone, "\n".join(script), {**fixed, **variables}, self.tools)
        return Result(clone, code, output)

    def request(self, repo, head):
        return self._run(
            repo,
            repo.git("rev-parse", head),
            {
                "CI_PIPELINE_SOURCE": "merge_request_event",
                "CI_MERGE_REQUEST_DIFF_BASE_SHA": repo.git("merge-base", "main", head),
                "CI_MERGE_REQUEST_TARGET_BRANCH_NAME": "main",
                "CI_MERGE_REQUEST_PROJECT_ID": "7",
                "CI_MERGE_REQUEST_PROJECT_URL": "https://gitlab.invalid/a/b",
            },
        )

    def push(self, repo, before, sha):
        return self._run(
            repo, sha, {"CI_PIPELINE_SOURCE": "push", "CI_COMMIT_BEFORE_SHA": before}
        )


@pytest.fixture(params=[GitHub, GitLab])
def ci(request, tmp_path):
    tools = tmp_path / "tools"
    tools.mkdir()
    program = tools / "boundarydiff"
    program.write_text(
        f'#!/bin/sh\nexec {shlex.quote(sys.executable)} -m boundarydiff.cli "$@"\n',
        encoding="utf-8",
    )
    program.chmod(0o755)
    scratch = tmp_path / "scratch"
    scratch.mkdir()
    return request.param(tools, scratch)


@pytest.fixture
def repo(tmp_path):
    found = Repo(tmp_path / "repo")
    found.commit({"web.yaml": service("web"), "boundary-policy.yaml": POLICY})
    return found


REPORTS = {"diff.json", "diff.md", "policy.md"}


def test_request_without_a_finding_passes(ci, repo):
    repo.branch("topic")
    repo.commit({"api.yaml": service("api")})
    result = ci.request(repo, "topic")
    assert result.code == 0, result.output
    assert result.artifacts == REPORTS


def test_rejected_request_leaves_its_reports(ci, repo):
    repo.branch("topic")
    repo.commit({"web.yaml": service("web", "LoadBalancer")})
    result = ci.request(repo, "topic")
    assert result.code == 1
    assert "New public ingress" in result.output
    assert result.artifacts == REPORTS


def test_request_cannot_weaken_the_policy_that_reviews_it(ci, repo):
    repo.branch("topic")
    repo.commit(
        {"web.yaml": service("web", "LoadBalancer"), "boundary-policy.yaml": WEAK}
    )
    result = ci.request(repo, "topic")
    assert result.code == 1
    assert "New public ingress" in result.output


def test_request_is_reviewed_by_the_current_policy_of_the_base_branch(ci, repo):
    # The branch starts at a commit that still has a weaker policy.
    old = repo.commit({"boundary-policy.yaml": WEAK})
    repo.commit({"boundary-policy.yaml": POLICY})
    repo.branch("topic", old)
    repo.commit({"web.yaml": service("web", "LoadBalancer")})
    result = ci.request(repo, "topic")
    assert result.code == 1
    assert "New public ingress" in result.output


def test_request_is_not_charged_with_what_the_base_branch_removed(ci, repo):
    repo.commit({"old.yaml": service("old", "LoadBalancer")})
    repo.branch("topic")
    repo.commit({"api.yaml": service("api")})
    repo.git("checkout", "-q", "main")
    repo.commit({"old.yaml": service("old")})
    result = ci.request(repo, "topic")
    assert result.code == 0, result.output


def test_push_is_compared_with_the_commit_before_it(ci, repo):
    before = repo.git("rev-parse", "HEAD")
    repo.commit({"api.yaml": service("api")})
    sha = repo.commit({"web.yaml": service("web", "LoadBalancer")})
    result = ci.push(repo, before, sha)
    assert result.code == 1
    assert "New public ingress" in result.output
    assert result.artifacts == REPORTS
    assert ci.push(repo, sha, sha).code == 0


@pytest.mark.parametrize("before", [ZERO, "", "1" * 40])
def test_push_without_the_commit_before_it_fails_and_says_so(ci, repo, before):
    result = ci.push(repo, before, repo.git("rev-parse", "HEAD"))
    assert result.code == 1
    assert "The base commit is not in the checkout" in result.output
    assert not result.artifacts


def test_first_adoption_fails_until_the_policy_is_merged(ci, repo):
    repo.git("rm", "-q", "boundary-policy.yaml")
    repo.git("commit", "-q", "-m", "no policy yet")
    repo.branch("topic")
    repo.commit({"boundary-policy.yaml": POLICY})
    result = ci.request(repo, "topic")
    assert result.code == 1
    assert "The base branch has no boundary-policy.yaml" in result.output
    assert result.artifacts == REPORTS - {"policy.md"}
