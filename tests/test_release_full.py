"""Offline tests of the installer tag's decision to reuse a completed PR run."""
from datetime import timedelta
import os
from pathlib import Path
import re
import subprocess
import unittest
from unittest.mock import patch

import release_full as policy


REPO = "example/Veiltrium"
BASE, HEAD, MERGE, SQUASH, TREE = (letter * 40 for letter in "abcde")
NOW = policy.timestamp("2027-01-01T04:00:00Z")
FINISHED = "2027-01-01T03:00:00Z"


def job(name, steps=()):
    return {
        "name": name, "run_id": 25, "run_attempt": 1, "head_sha": HEAD,
        "status": "completed", "conclusion": "success",
        "started_at": "2027-01-01T02:05:00Z", "completed_at": FINISHED,
        "labels": ["ubuntu-26.04" if "26.04" in name else "ubuntu-24.04"],
        "steps": [{"name": s, "status": "completed", "conclusion": "success"} for s in sorted(steps)],
    }


class ReleaseFull(unittest.TestCase):
    def setUp(self):
        self.pr = {
            "number": 17, "merge_commit_sha": SQUASH, "merged_at": "2027-01-01T03:30:00Z",
            "state": "closed", "draft": False,
            "head": {"repo": {"full_name": REPO}, "sha": HEAD},
            "base": {"repo": {"full_name": REPO}, "sha": BASE, "ref": "main"},
        }
        self.ref = {"ref": "refs/pull/17/merge", "sha": MERGE,
                    "path": f"{REPO}/.github/workflows/e2e.yml@{MERGE}"}
        self.run_info = {
            "id": 25, "run_number": 12, "run_attempt": 1, "head_sha": HEAD,
            "path": ".github/workflows/integration.yml", "event": "pull_request",
            "run_started_at": "2027-01-01T02:00:00Z",
            "status": "completed", "conclusion": "success", "updated_at": FINISHED,
            "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO},
            "pull_requests": [], "referenced_workflows": [self.ref],
        }
        self.runs = {"total_count": 1, "workflow_runs": [self.run_info]}
        self.snapshot = {"sha": MERGE, "tree": {"sha": TREE}, "parents": [{"sha": BASE}, {"sha": HEAD}]}
        self.jobs = [job("plan"), job("CI policy"), job("system / validate")]
        for name in policy.INSTALLS:
            required, skipped = policy.expected_steps(name)
            install = job(name, required)
            install["steps"].extend({"name": s, "status": "completed", "conclusion": "skipped"}
                                    for s in sorted(skipped))
            self.jobs.append(install)
        self.jobs.append(job("system / upgrade from v2026.10.13.1 (ubuntu-24.04)", policy.UPGRADE_STEPS))
        self.panel = {"tag_name": "panel-v0.4.0", "published_at": FINISHED,
                      "draft": False, "prerelease": False, "assets": []}
        self.script = 'PANEL_VERSION="panel-v0.4.0"\n'
        for component in ("panel", "node"):
            for arch in ("amd64", "arm64"):
                sha = str(len(self.panel["assets"])) * 64
                self.script += f'{component.upper()}_SHA256_{arch.upper()}="{sha}"\n'
                self.panel["assets"].append({
                    "name": f"veiltrium-{component}-linux-{arch}", "size": 1,
                    "state": "uploaded", "digest": "sha256:" + sha,
                })
        self.responses = {
            f"commits/{SQUASH}/pulls?per_page=100": [self.pr],
            f"actions/workflows/integration.yml/runs?event=pull_request&head_sha={HEAD}&per_page=100": self.runs,
            f"git/commits/{MERGE}": self.snapshot,
            "actions/runs/25/attempts/1/jobs?per_page=100": {"total_count": len(self.jobs), "jobs": self.jobs},
            "releases/tags/panel-v0.4.0": self.panel,
        }
        for ref in (TREE, "refs/tags/panel-v0.4.0"):
            self.responses[f"git/trees/{ref}"] = {"truncated": False, "tree": [
                {"path": "node", "type": "tree", "sha": BASE},
                {"path": "panel", "type": "tree", "sha": HEAD},
            ]}

    def verify(self, now=NOW):
        return policy.verified_run(self.responses.__getitem__, REPO, SQUASH, TREE, self.script, now)

    def reject(self, obj, **changes):
        for field, value in changes.items():
            with self.subTest(field=field, value=value), patch.dict(obj, {field: value}):
                with self.assertRaises(policy.NeedFull):
                    self.verify()

    def test_squash_reuses_actual_merge_tree_despite_three_different_commits(self):
        result = self.verify()
        self.assertIn("PR #17", result)
        self.assertIn("/actions/runs/25/attempts/1", result)
        self.assertIn(TREE, result)

    def test_different_tree_or_unrelated_merge(self):
        self.reject(self.snapshot, sha=HEAD, tree={"sha": HEAD}, parents=[{"sha": BASE}, {"sha": SQUASH}])
        self.reject(self.ref, ref="refs/pull/18/merge", path=f"{REPO}/.github/workflows/fast.yml@{MERGE}")
        self.reject(self.run_info, referenced_workflows=[])

    def test_only_merged_pr_to_main_from_same_repo(self):
        pulls = next(iter(self.responses))
        for records in ([], [self.pr, self.pr]):
            with patch.dict(self.responses, {pulls: records}), self.assertRaises(policy.NeedFull):
                self.verify()
        self.reject(self.pr, state="open", draft=True, merged_at=None, merge_commit_sha=HEAD)
        self.reject(self.pr["head"]["repo"], full_name="fork/Veiltrium")
        self.reject(self.pr["base"], ref="staging")
        self.reject(self.pr["base"]["repo"], full_name="other/repo")

    def test_untrusted_or_unfinished_workflow(self):
        self.reject(self.run_info, event="workflow_dispatch", path=".github/workflows/fast.yml",
                    conclusion="cancelled", status="in_progress", head_sha=MERGE)
        self.reject(self.run_info["head_repository"], full_name="fork/Veiltrium")
        self.reject(self.run_info["repository"], full_name="other/repo")
        self.reject(self.runs, total_count=101)

    def test_latest_run_only_and_never_cherry_pick_a_success(self):
        newer = dict(self.run_info, run_number=13, id=31, conclusion="failure")
        self.runs.update(total_count=2, workflow_runs=[self.run_info, newer])
        with self.assertRaises(policy.NeedFull):
            self.verify()
        newer["run_number"] = 11
        self.assertIn("PR #17", self.verify())

    def test_old_or_postmerge_runs(self):
        for hours in (25, -2):
            with self.assertRaises(policy.NeedFull):
                self.verify(NOW + timedelta(hours=hours))
        self.reject(self.run_info, updated_at="2027-01-01T03:33:00Z")
        self.reject(self.jobs[-1], completed_at="2026-12-30T00:00:00Z")

    def test_jobs_must_all_succeed_in_one_attempt(self):
        for j in self.jobs:
            self.reject(j, run_id=99, run_attempt=2, head_sha=MERGE, status="queued", conclusion="skipped")
        self.reject(self.jobs[3], labels=["ubuntu-26.04"], name="system / integration (ubuntu-24.04)")
        self.reject(self.jobs[4], name=self.jobs[3]["name"])
        self.jobs.pop()
        with self.assertRaises(policy.NeedFull):
            self.verify()

    def test_require_every_suite_on_each_os_and_reject_the_old_layout(self):
        names = {f"system / full {suite} (ubuntu-{os_version})"
                 for suite in ("network", "reality", "clients") for os_version in ("24.04", "26.04")}
        self.assertEqual(set(policy.INSTALLS), names)
        for item in self.jobs[3:-1]:
            other = "ubuntu-26.04" if "24.04" in item["name"] else "ubuntu-24.04"
            self.reject(item, name=f"system / full ({other})", labels=[other])
            self.reject(item, steps=item["steps"][1:], started_at="2027-01-01T01:58:00Z")
            self.reject(item, steps=item["steps"] + [item["steps"][0]])
        self.reject(self.jobs[3], steps=self.jobs[5]["steps"])
        self.reject(self.jobs[5], steps=self.jobs[7]["steps"])
        self.reject(self.jobs[7], steps=self.jobs[3]["steps"])

    def test_partial_rerun_relabels_old_jobs_with_the_new_attempt_number(self):
        self.run_info["run_attempt"] = 2
        for item in self.jobs:
            item["run_attempt"] = 2
        self.responses["actions/runs/25/attempts/2/jobs?per_page=100"] = self.responses.pop(
            "actions/runs/25/attempts/1/jobs?per_page=100")
        self.assertIn("/attempts/2", self.verify())
        self.reject(self.jobs[-1], started_at="2027-01-01T01:45:00Z", completed_at="2027-01-01T03:01:00Z")
        self.jobs[4].update(started_at="2027-01-01T01:00:00Z", completed_at="2027-01-01T01:59:55Z")
        with self.assertRaisesRegex(policy.NeedFull, "partial rerun"):
            self.verify()

    def test_only_published_binaries_and_complete_suite(self):
        for j in self.jobs[3:]:
            self.reject(j, steps=[])
            for step in j["steps"]:
                self.reject(step, conclusion="skipped" if step["conclusion"] == "success" else "success")

    def test_component_assets_must_still_match_all_four_pins(self):
        self.reject(self.panel, draft=True, prerelease=True, published_at=None, assets=[], tag_name="panel-v0.4.1")
        for asset in self.panel["assets"]:
            self.reject(asset, state="starter", size=0, digest="sha256:" + "f" * 64)

    def test_component_tag_still_matches_both_source_trees(self):
        source = self.responses["git/trees/refs/tags/panel-v0.4.0"]
        self.reject(source, truncated=True, tree=[])
        for item in source["tree"]:
            self.reject(item, sha=MERGE, type="blob")

    def test_forced_or_unavailable_evidence_falls_back_to_full(self):
        with patch.dict(os.environ, GITHUB_REPOSITORY=REPO, GITHUB_SHA=SQUASH, FORCE_FULL="true"), \
                patch("subprocess.check_output") as fetch:
            self.assertFalse(policy.decide()[0])
            fetch.assert_not_called()
        for invalid in [OSError(), subprocess.CalledProcessError(1, "gh"), subprocess.TimeoutExpired("gh", 20),
                        b"invalid json", b'{"error":"rate limit"}', b'[{}]', b'null']:
            with self.subTest(error=invalid), patch.dict(os.environ, GITHUB_REPOSITORY=REPO, GITHUB_SHA=SQUASH,
                                                        FORCE_FULL=""), \
                    patch("subprocess.check_output", side_effect=[f"{SQUASH} {TREE}", invalid]):
                self.assertFalse(policy.decide()[0])

    def test_job_contract_still_exists_in_workflows(self):
        workflows = Path(__file__).resolve().parents[1] / ".github/workflows"
        suite = (workflows / "e2e.yml").read_text(encoding="utf-8")
        for name in policy.UPGRADE_STEPS:
            self.assertIn(f"- name: {name}\n", suite)
        release = (workflows / "installer-release.yml").read_text(encoding="utf-8")
        self.assertIn("needs.full_plan.outputs.reuse != 'true'", release)
        self.assertIn("needs.full_plan.outputs.reuse == 'true' && needs.test.result == 'skipped'", release)
        for job_name in ("preflight", "full_plan", "fast", "test"):
            self.assertIn(f"needs.{job_name}.result == 'success'", release)
        self.assertIn("!cancelled()", release)

    def test_workflow_routes_all_named_steps_to_the_expected_suites(self):
        path = Path(__file__).resolve().parents[1] / ".github/workflows/e2e.yml"
        install = path.read_text(encoding="utf-8").split("\n  install:\n")[1].split("\n  upgrade:\n")[0]
        self.assertIn("fail-fast: false", install)
        self.assertNotIn("continue-on-error:", install)
        self.assertIn("""fromJSON(inputs.profile == 'integration' && '["integration"]' || '["network","reality","clients"]')""", install)
        self.assertIn("""fromJSON(inputs.profile == 'integration' && '["ubuntu-24.04"]' || '["ubuntu-26.04","ubuntu-24.04"]')""", install)
        # Match only the simple conditions used by this workflow. New conditions need a coverage review.
        steps = re.findall(r"^      - name: (.+)\n(?:        if: (.+)\n)?", install, re.M)
        self.assertEqual(len(steps), len(dict(steps)))
        for name, (suite, _) in policy.INSTALLS.items():
            active = {"", "always()", "${{ inputs.release_panel }}", "${{ inputs.profile == 'full' }}",
                      "${{ matrix.suite == '" + suite + "' }}",
                      "${{ matrix.suite == '" + suite + "' || matrix.suite == 'integration' }}"}
            if suite != "reality":
                active.add("${{ matrix.suite != 'reality' }}")
            passed, skipped = policy.expected_steps(name)
            self.assertEqual({title for title, cond in steps if cond in active}, passed)
            self.assertEqual({title for title, cond in steps if cond not in active}, skipped)

        integration = {"", "always()", "${{ inputs.release_panel }}", "${{ inputs.profile == 'integration' }}",
                       "${{ matrix.suite != 'reality' }}",
                       "${{ matrix.suite == 'network' || matrix.suite == 'integration' }}",
                       "${{ matrix.suite == 'clients' || matrix.suite == 'integration' }}"}
        common = policy.PUBLISHED_STEPS - {
            "Reboot simulation (cold firewall, sysctl, services)",
            "Local test sites (Reality candidates, a slow download target)",
            "Verify services and cleanup after FULL",
        }
        self.assertEqual({title for title, cond in steps if cond in integration}, common | policy.CLIENT_TOOLS | {
            "AmneziaWG service, real client, forwarding, isolation and key rotation",
            "Dual-stack split routing and full tunnel with sing-box and TrustTunnel",
            "Added clients (real clients on every protocol, re-run, rollback, revoke)",
            "Web panel (loopback only, helper, login and CSRF rules, a client change, new password)",
            "Standby state and device bundles (integration)",
        })
