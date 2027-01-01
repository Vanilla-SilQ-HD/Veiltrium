#!/usr/bin/env python3
"""Use GitHub's PR test merge and job records to decide whether to repeat FULL."""
import json
import os
import re
import subprocess
from datetime import datetime, timedelta, timezone
from pathlib import Path


MAX_AGE = timedelta(hours=24)
SYSTEMS = ("ubuntu-24.04", "ubuntu-26.04")
INSTALLS = {f"system / full {suite} ({os_label})": (suite, os_label)
            for suite in ("network", "reality", "clients") for os_label in SYSTEMS}
UPGRADE = "system / upgrade from v2026.10.13.1 (ubuntu-24.04)"
REQUIRED_JOBS = {"plan", "system / validate", *INSTALLS, UPGRADE, "CI policy"}
PUBLISHED_STEPS = {
    "Emulate a fresh VPS (sshd with password and root login)",
    "Verify the published panel and node contain this source",
    "Verify the published panel and installed helper",
    "Record listeners on the preferred Reality port",
    "Install (first run)",
    "Verify and remember the selected Reality endpoint",
    "Assertions",
    "Firewall seen from outside (separate network namespace)",
    "Reboot simulation (cold firewall, sysctl, services)",
    "Hysteria client with the share link (URI)",
    "Local test sites (Reality candidates, a slow download target)",
    "Verify services and cleanup after FULL",
    "Diagnostics",
}
CLIENT_TOOLS = {
    "TrustTunnel client end-to-end",
    "Router config exactly as delivered (AWG Manager sing-box, key pinning)",
}
SUITE_STEPS = {
    "network": CLIENT_TOOLS | {
        "AmneziaWG service, real client, forwarding, isolation and key rotation",
        "What Russia sees (RKN block list, Globalping probes)",
        "Dual-stack split routing and full tunnel with sing-box and TrustTunnel",
        "fail2ban bans real failed password logins (from outside)",
        "Second run changes nothing, restarts nothing, drops no connection, does not reboot",
        "A failed Hysteria or TrustTunnel change restores the previous settings",
        "Hysteria and TrustTunnel names are their own saved settings, independent of Reality",
        "Re-run with a failing Reality check keeps the working node and its link",
        "Home-network probe (Keenetic simulation with the router's sing-box)",
        "Non-default Reality and TrustTunnel ports survive a plain re-run",
    },
    "reality": {
        "Reality site selection, re-selection, rollback, interruption, lock, trial",
    },
    "clients": CLIENT_TOOLS | {
        "Added clients (real clients on every protocol, re-run, rollback, revoke)",
        "Web panel (loopback only, helper, login and CSRF rules, a client change, new password)",
        "Features of 2026-10-20 (traffic, limits, reset, standby, alerts, short command; export, uninstall and import last)",
    },
}
UPGRADE_STEPS = {
    "Emulate a fresh VPS",
    "Install the release in use",
    "Upgrade to this version (moves the node to the Veiltrium names)",
    "Verify the published panel after upgrade",
    "Links of the moved node work",
    "Diagnostics",
}
SKIPPED_IN_RELEASE = {
    "Build the web panel of this commit",
    "Standby state and device bundles (integration)",
    "Verify the source panel survived installer re-runs",
}


class NeedFull(Exception):
    """The available evidence does not establish a reusable FULL."""


def require(condition, reason):
    if not condition:
        raise NeedFull(reason)


def timestamp(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)


def checked_sha(value):
    require(re.fullmatch(r"[a-f0-9]{40}", value), "invalid commit SHA")
    return value


def positive_id(value):
    require(type(value) is int and value > 0, "invalid GitHub ID")
    return value


def expected_steps(name):
    if name == UPGRADE:
        return UPGRADE_STEPS, set()
    suite, _ = INSTALLS[name]
    required = PUBLISHED_STEPS | SUITE_STEPS[suite]
    skipped = SKIPPED_IN_RELEASE.union(*SUITE_STEPS.values()) - required
    return required, skipped


def verify_jobs(response, run, now):
    jobs = response["jobs"]
    require(response["total_count"] == len(jobs) == len(REQUIRED_JOBS)
            and {j["name"] for j in jobs} == REQUIRED_JOBS, "incomplete FULL job set")
    started, finished = timestamp(run["run_started_at"]), timestamp(run["updated_at"])
    for job in jobs:
        name = job["name"]
        require(job["run_id"] == run["id"] and job["run_attempt"] == run["run_attempt"]
                and job["head_sha"] == run["head_sha"] and job["status"] == "completed"
                and job["conclusion"] == "success", "job failed, skipped or from a different run")
        # GitHub assigns the new attempt number even to jobs copied from a partial rerun.
        completed = timestamp(job["completed_at"])
        require(started <= timestamp(job["started_at"]) <= completed <= finished,
                "partial rerun or inconsistent job times")
        if name not in INSTALLS and name != UPGRADE:
            continue
        require(now - MAX_AGE <= completed, "FULL is stale")
        os_label = "ubuntu-24.04" if name == UPGRADE else INSTALLS[name][1]
        require(job["labels"] == [os_label], "unexpected runner")
        required, skipped = expected_steps(name)
        steps = {step["name"]: step for step in job["steps"]}
        require(len(steps) == len(job["steps"]) and (required | skipped) <= steps.keys(),
                f"missing or duplicate steps in {name}")
        for title, step in steps.items():
            expected = "skipped" if title in skipped else "success"
            require(step["status"] == "completed" and step["conclusion"] == expected,
                    f"unexpected skipped, failed or source-build step in {name}")


def component_trees(api, ref):
    root = api(f"git/trees/{ref}")
    require(root["truncated"] is False, "incomplete component source tree")
    dirs = {item["path"]: checked_sha(item["sha"]) for item in root["tree"]
            if item["type"] == "tree" and item["path"] in ("panel", "node")}
    require(len(dirs) == 2, "missing component source")
    return dirs


def verify_pins(api, script, tree):
    """Recheck the current component tag and assets even if the installer is identical."""
    tag, = re.findall(r'^PANEL_VERSION="(panel-v[0-9]+\.[0-9]+\.[0-9]+)"$', script, re.M)
    release = api(f"releases/tags/{tag}")
    require(release["tag_name"] == tag and release["draft"] is False
            and release["prerelease"] is False and release["published_at"], "component release unavailable")
    assets = {a["name"]: a["digest"] for a in release["assets"] if a["state"] == "uploaded" and a["size"] > 0}
    for component in ("panel", "node"):
        for arch in ("amd64", "arm64"):
            key = f"{component}_SHA256_{arch}".upper()
            digest, = re.findall(rf'^{key}="([0-9a-f]{{64}})"$', script, re.M)
            require(assets.get(f"veiltrium-{component}-linux-{arch}") == f"sha256:{digest}",
                    "published component missing or changed")
    require(component_trees(api, f"refs/tags/{tag}") == component_trees(api, tree),
            "component tag source differs from the release")


def verified_run(api, repo, commit, tree, script, now):
    pulls = api(f"commits/{checked_sha(commit)}/pulls?per_page=100")
    merged = [pr for pr in pulls if pr["merge_commit_sha"] == commit and pr["merged_at"]
              and pr["state"] == "closed" and pr["draft"] is False and pr["base"]["ref"] == "main"
              and pr["base"]["repo"]["full_name"] == pr["head"]["repo"]["full_name"] == repo]
    require(len(pulls) < 100 and len(merged) == 1, "tag does not identify a unique merged same-repository PR to main")
    pr = merged[0]
    number = positive_id(pr["number"])
    head = checked_sha(pr["head"]["sha"])
    runs = api(f"actions/workflows/integration.yml/runs?event=pull_request&head_sha={head}&per_page=100")
    require(runs["total_count"] == len(runs["workflow_runs"]) > 0, "no complete PR run history")
    # Never search past a newer failed, cancelled or still-running check for an older success.
    run = max(runs["workflow_runs"], key=lambda item: positive_id(item["run_number"]))
    require(run["path"] == ".github/workflows/integration.yml" and run["event"] == "pull_request"
            and run["repository"]["full_name"] == run["head_repository"]["full_name"] == repo
            and run["head_sha"] == head and run["status"] == "completed" and run["conclusion"] == "success",
            "latest PR run is not a successful integration workflow")
    require(now - MAX_AGE <= timestamp(run["updated_at"]) <= timestamp(pr["merged_at"]) <= now,
            "no recent successful run before merge")

    # The run's head SHA is the PR branch. The local reusable workflow records
    # the synthetic merge commit actually checked out on the runners.
    refs = run["referenced_workflows"]
    require(len(refs) == 1, "ambiguous reusable workflow")
    tested = checked_sha(refs[0]["sha"])
    require(refs[0]["ref"] == f"refs/pull/{number}/merge"
            and refs[0]["path"] == f"{repo}/.github/workflows/e2e.yml@{tested}",
            "missing matching PR merge reference for e2e.yml")
    snapshot = api(f"git/commits/{tested}")
    require(snapshot["sha"] == tested and snapshot["tree"]["sha"] == checked_sha(tree)
            and [parent["sha"] for parent in snapshot["parents"]] == [pr["base"]["sha"], head],
            "PR test merge does not match the release tree or PR parents")

    run_id = positive_id(run["id"])
    attempt = positive_id(run["run_attempt"])
    verify_jobs(api(f"actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100"), run, now)
    verify_pins(api, script, tree)
    return f"PR #{number} · https://github.com/{repo}/actions/runs/{run_id}/attempts/{attempt} · tree {tree}"


def decide():
    def api(path):
        return json.loads(subprocess.check_output(
            ["gh", "api", f"repos/{repo}/{path}"], timeout=20, stderr=subprocess.DEVNULL))

    if os.getenv("FORCE_FULL", "").lower() not in ("", "false", "0"):
        return False, "VT_FORCE_RELEASE_FULL is enabled"
    try:
        repo = os.environ["GITHUB_REPOSITORY"]
        commit, tree = subprocess.check_output(
            ["git", "log", "-1", "--format=%H %T", "HEAD"], text=True, timeout=10).split()
        require(commit == os.environ["GITHUB_SHA"], "unexpected release checkout")
        evidence = verified_run(api, repo, commit, tree, Path("veiltrium.sh").read_text(encoding="utf-8"),
                                datetime.now(timezone.utc))
        return True, evidence
    except NeedFull as exc:
        return False, str(exc)
    except (OSError, subprocess.SubprocessError, ValueError, LookupError, TypeError) as exc:
        return False, f"incomplete GitHub or Git evidence ({type(exc).__name__})"


if __name__ == "__main__":
    reuse, reason = decide()
    message = f"{'Reuse PR FULL' if reuse else 'Run release FULL'} — {reason}"
    print(message)
    if summary := os.getenv("GITHUB_STEP_SUMMARY"):
        with Path(summary).open("a", encoding="utf-8") as f:
            print(f"### Installer release\n\n{message}", file=f)
    if output := os.getenv("GITHUB_OUTPUT"):
        with Path(output).open("a", encoding="utf-8") as f:
            print(f"reuse={str(reuse).lower()}", file=f)
