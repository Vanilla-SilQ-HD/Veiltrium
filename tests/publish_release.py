#!/usr/bin/env python3
"""Publish verified files from the current tag without replaying successful writes."""
import errno
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time


FILES = {
    "installer": ("veiltrium.sh", "veiltrium.sh.sig"),
    "panel": ("veiltrium-node-linux-amd64", "veiltrium-node-linux-arm64",
              "veiltrium-panel-linux-amd64", "veiltrium-panel-linux-arm64", "NODE-LICENSES.txt"),
}


class Stop(Exception):
    """The release cannot be safely continued."""


class Temporary(Exception):
    def __init__(self, reason, wait=0):
        super().__init__(reason)
        self.wait = wait


def require(ok, message):
    if not ok:
        raise Stop(message)


def check_status(response, method):
    status = response.status
    after = response.getheader("Retry-After")
    exhausted = response.getheader("X-RateLimit-Remaining") == "0"
    limited = status == 429 or (status == 403 and (after is not None or exhausted))
    if limited or status in (408, 500, 502, 503, 504):
        wait = 60 if limited else 0
        if after is not None:
            require(after.isdigit(), "Unsupported Retry-After")
            wait = int(after)
        if exhausted:
            reset = response.getheader("X-RateLimit-Reset", "")
            require(reset.isdigit(), "Missing rate limit reset time")
            wait = max(wait, int(reset) - int(time.time()) + 1)
        require(wait <= 120, f"HTTP {status}, retry delay exceeds two minutes")
        raise Temporary(f"HTTP {status}", wait)
    require(status == (201 if method == "POST" else 200), f"GitHub {method} failed with HTTP {status}")


def request(method, path, data=None, *, upload=False):
    # Never follow redirects with the token or use an upload host from remote data.
    host = "uploads.github.com" if upload else "api.github.com"
    conn = http.client.HTTPSConnection(host, timeout=45)
    headers = {"Authorization": "Bearer " + os.environ["GH_TOKEN"],
               "User-Agent": "Veiltrium-release", "Accept": "application/vnd.github+json",
               "X-GitHub-Api-Version": "2026-03-10", "Cache-Control": "no-cache"}
    if data is not None:
        headers["Content-Type"] = "application/octet-stream" if upload else "application/json"
        if not upload:
            data = json.dumps(data).encode()
    try:
        conn.request(method, path, data, headers)
        response = conn.getresponse()
        check_status(response, method)
        return json.loads(response.read())
    except socket.gaierror as error:
        if error.errno != socket.EAI_AGAIN:
            raise
        raise Temporary("temporary DNS failure") from error
    except (TimeoutError, ConnectionError, http.client.IncompleteRead) as error:
        raise Temporary(type(error).__name__) from error
    except OSError as error:
        if error.errno not in (errno.ENETUNREACH, errno.EHOSTUNREACH):
            raise
        raise Temporary("network unreachable") from error
    finally:
        conn.close()


def pause(operation, attempt, error):
    delay = max(5 * attempt, error.wait)
    print(f"::warning::{operation} failed ({error}). Checking GitHub in {delay}s "
          f"after attempt {attempt}/3.", flush=True)
    time.sleep(delay)


def read(path):
    for attempt in range(1, 4):
        try:
            return request("GET", path)
        except Temporary as error:
            if attempt == 3:
                raise Stop(f"GitHub lookup failed ({error})") from error
            pause("GitHub lookup", attempt, error)


def ensure(operation, check, write):
    """An interrupted write may have succeeded. Check before every attempt and after the last."""
    for attempt in range(1, 4):
        result = check()
        if result is not None:
            return result
        try:
            write()
        except Temporary as error:
            pause(operation, attempt, error)
            continue
        # Acknowledged writes must become visible. Never repeat an acknowledged POST.
        break
    result = check()
    require(result is not None, f"Could not confirm {operation}")
    return result


def files_for(kind, directory):
    names = FILES[kind]
    files = {name: (directory / name).read_bytes() for name in (*names, "SHA256SUMS")}
    require(all(files.values()), "Empty release file")
    manifest = "".join(f"{hashlib.sha256(files[n]).hexdigest()}  {n}\n" for n in names)
    require(files["SHA256SUMS"] == manifest.encode(), "Unexpected SHA256SUMS")
    return files


def publish(kind, repo, tag, sha, run_id, notes, files):
    installer = kind == "installer"
    pattern = r"v[0-9]{4}\.[0-9]{2}\.[0-9]{2}(?:\.[0-9]{1,3})?" if installer else r"panel-v[0-9]+\.[0-9]+\.[0-9]+"
    require(re.fullmatch(pattern, tag) and re.fullmatch(r"[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+", repo)
            and re.fullmatch("[0-9a-f]{40}", sha) and run_id.isdigit() and notes.strip(), "Invalid release context")
    base = f"/repos/{repo}"
    releases = base + "/releases"
    title = f"Veiltrium {tag[1:]}" if installer else f"Veiltrium panel and node {tag[7:]}"
    draft_title = f"{title} (Actions run {run_id} at {sha})"
    expected = {name: (len(data), "sha256:" + hashlib.sha256(data).hexdigest()) for name, data in files.items()}

    def check_tag():
        require(read(f"{base}/commits/refs/tags/{tag}")["sha"] == sha, "Release tag moved")

    def write(method, path, data, *, upload=False):
        time.sleep(1)
        check_tag()
        return request(method, path, data, upload=upload)

    def find():
        # The by-tag endpoint omits drafts. Refuse ambiguous or unrelated drafts.
        matches = []
        page = 1
        while True:
            batch = read(f"{releases}?per_page=100&page={page}")
            require(isinstance(batch, list), "Invalid release list")
            matches.extend(item for item in batch if item["tag_name"] == tag)
            if len(batch) < 100:
                break
            page += 1
        require(len(matches) <= 1, "Multiple releases for this tag")
        if matches:
            value = matches[0]["id"]
            require(type(value) is int and value > 0, "Invalid release ID")
            return value

    def create():
        nonlocal created_id
        created_id = write("POST", releases, {
            "tag_name": tag, "target_commitish": sha, "name": draft_title,
            "body": notes, "draft": True, "prerelease": False,
        })["id"]

    check_tag()
    created_id = None
    release_id = ensure("draft creation", find, create)
    require(created_id is None or created_id == release_id, "Draft ID changed")
    path = f"{releases}/{release_id}"

    def state():
        item = read(path)
        draft = item["draft"]
        require(type(draft) is bool and item["id"] == release_id and item["tag_name"] == tag
                and item["prerelease"] is False and item["author"]["login"] == "github-actions[bot]"
                and item["name"] == (draft_title if draft else title)
                and item["body"].replace("\r\n", "\n").strip() == notes.strip(), "Release metadata conflict")
        if draft:
            require(item["upload_url"] == f"https://uploads.github.com{path}/assets{{?name,label}}",
                    "Unexpected upload endpoint")
        found = set()
        for asset in item["assets"]:
            name = asset["name"]
            require(name not in found and name in expected, "Unexpected or duplicate release asset")
            require(asset["state"] == "uploaded" and (asset["size"], asset.get("digest")) == expected[name],
                    f"Wrong size, missing digest, or incomplete upload for {name}")
            found.add(name)
        require(draft or (item["published_at"] and found == expected.keys()), "Incomplete public release")
        return draft, found

    def upload(name, data):
        ensure(f"upload {name}", lambda: True if name in state()[1] else None,
               lambda: write("POST", f"{path}/assets?name={name}", data, upload=True))

    for name, data in files.items():
        upload(name, data)

    def published():
        require(find() == release_id, "Release ID changed")
        draft, found = state()
        require(found == expected.keys(), "Incomplete draft")
        return None if draft else True

    ensure("publication", published, lambda: write("PATCH", path, {
        "draft": False, "name": title, "make_latest": "true" if installer else "false",
    }))
    check_tag()
    print(f"Verified https://github.com/{repo}/releases/tag/{tag}")


def main(kind):
    sha, tag = os.environ["GITHUB_SHA"], os.environ["GITHUB_REF_NAME"]
    require(os.environ["GITHUB_EVENT_NAME"] == "push" and os.environ["GITHUB_REF"] == f"refs/tags/{tag}"
            and subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip() == sha,
            "Expected a checkout of the pushed tag")
    notes = (Path(os.environ["RUNNER_TEMP"]) / "release-notes.md").read_text(encoding="utf-8")
    publish(kind, os.environ["GITHUB_REPOSITORY"], tag, sha, os.environ["GITHUB_RUN_ID"],
            notes, files_for(kind, Path("dist")))


if __name__ == "__main__":
    try:
        main(sys.argv[1])
    except (Stop, OSError, http.client.HTTPException, LookupError, TypeError, ValueError) as error:
        sys.exit(str(error) if isinstance(error, Stop) else f"Release stopped ({type(error).__name__})")
