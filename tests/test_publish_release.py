"""Replay interrupted GitHub releases offline, including lost success responses."""
from copy import deepcopy
import hashlib
import http.client
from pathlib import Path
import socket
import ssl
import tempfile
import unittest
from unittest.mock import Mock, call, patch

import publish_release as release


SHA = "a" * 40
TAG = "v2027.01.01.1"
REPO = "example/Veiltrium"
BASE = f"/repos/{REPO}/releases"


def files(kind="installer"):
    data = {n: n.encode() for n in release.FILES[kind]}
    data["SHA256SUMS"] = "".join(f"{hashlib.sha256(b).hexdigest()}  {n}\n" for n, b in data.items()).encode()
    return data


class API:
    """Track server state independently of the response received by the publisher."""
    def __init__(self):
        self.tag = TAG
        self.sha = SHA
        self.item = None
        self.writes = []
        self.before = Mock()
        self.after = Mock()

    def __call__(self, method, path, data=None, *, upload=False):
        if method == "GET":
            if path == f"/repos/{REPO}/commits/refs/tags/{self.tag}":
                return {"sha": self.sha}
            if path == BASE + "?per_page=100&page=1":
                return [deepcopy(self.item)] if self.item else []
            if path == BASE + "/42" and self.item:
                return deepcopy(self.item)
            raise AssertionError(path)
        if method == "POST" and path == BASE and not upload:
            action = "create"
        elif method == "POST" and path.startswith(BASE + "/42/assets?name=") and upload:
            action = path.split("=")[-1]
        elif method == "PATCH" and path == BASE + "/42" and not upload:
            action = "publish"
        else:
            raise AssertionError((method, path))
        self.writes.append(action)
        self.before(action)
        if action == "create":
            assert not self.item and data["draft"] and data["target_commitish"] == self.sha
            self.item = dict(data, id=42, assets=[], author={"login": "github-actions[bot]"},
                             upload_url=f"https://uploads.github.com{BASE}/42/assets{{?name,label}}")
        elif action == "publish":
            assert self.item["draft"] and data["draft"] is False
            self.item.update(data, published_at="2027-01-01T10:00:00Z")
        else:
            assert self.item["draft"] and action not in [a["name"] for a in self.item["assets"]]
            self.item["assets"].append({"name": action, "size": len(data), "state": "uploaded",
                                        "digest": "sha256:" + hashlib.sha256(data).hexdigest()})
        self.after(action)
        return deepcopy(self.item)


class Publish(unittest.TestCase):
    def setUp(self):
        self.api = API()
        self.request = self.enterContext(patch.object(release, "request", side_effect=self.api))
        self.sleep = self.enterContext(patch.object(release.time, "sleep"))
        self.enterContext(patch("builtins.print"))

    def publish(self, kind="installer", run="11"):
        release.publish(kind, REPO, self.api.tag, SHA, run, "release notes", files(kind))

    def test_only_the_failed_request_repeats(self):
        for operation in ("create", *files(), "publish"):
            with self.subTest(operation=operation):
                self.api = API()
                self.request.side_effect = self.api
                def fail_once(action):
                    if action == operation and self.api.writes.count(action) == 1:
                        raise release.Temporary("HTTP 500")
                self.api.before.side_effect = fail_once
                self.publish()
                expected = ["create", *files(), "publish"]
                expected.insert(expected.index(operation), operation)
                self.assertEqual(self.api.writes, expected)
                self.assertFalse(self.api.item["draft"])
                self.assertEqual(self.api.item["make_latest"], "true")
                self.assertEqual(self.api.item["name"], "Veiltrium 2027.01.01.1")

    def test_lost_responses_and_an_existing_public_release(self):
        self.api.after.side_effect = release.Temporary("HTTP 500")
        self.publish()
        self.assertEqual(self.api.writes, ["create", *files(), "publish"])
        self.api.writes.clear()
        self.publish(run="12")
        self.assertEqual(self.api.writes, [])

    def test_retry_limit_and_resume_own_draft(self):
        def fail(action):
            if action == "veiltrium.sh.sig":
                raise release.Temporary("connection reset")
        self.api.before.side_effect = fail
        with self.assertRaisesRegex(release.Stop, "Could not confirm upload"):
            self.publish()
        self.assertEqual(self.api.writes, ["create", "veiltrium.sh"] + ["veiltrium.sh.sig"] * 3)
        self.assertTrue(self.api.item["draft"])
        self.api.writes.clear()
        self.api.before.side_effect = None
        with self.assertRaisesRegex(release.Stop, "metadata conflict"):
            self.publish(run="12")
        self.assertEqual(self.api.writes, [])
        self.publish()
        self.assertEqual(self.api.writes, ["veiltrium.sh.sig", "SHA256SUMS", "publish"])

    def test_panel_is_never_latest(self):
        self.api.tag = "panel-v0.4.0"
        self.publish("panel")
        self.assertEqual(self.api.writes, ["create", *files("panel"), "publish"])
        self.assertEqual(self.api.item["name"], "Veiltrium panel and node 0.4.0")
        self.assertEqual(self.api.item["make_latest"], "false")

    def test_do_not_retry_an_acknowledged_but_missing_asset(self):
        self.api.after.side_effect = lambda action: self.api.item["assets"].clear()
        with self.assertRaisesRegex(release.Stop, "Could not confirm"):
            self.publish()
        self.assertEqual(self.api.writes, ["create", "veiltrium.sh"])

    def test_moved_tag_and_unconfirmed_lookups_block_writes(self):
        self.api.after.side_effect = lambda action: setattr(self.api, "sha", "b" * 40)
        with self.assertRaisesRegex(release.Stop, "tag moved"):
            self.publish()
        self.assertEqual(self.api.writes, ["create"])
        self.sleep.reset_mock()
        self.request.side_effect = release.Temporary("HTTP 503")
        with self.assertRaisesRegex(release.Stop, "lookup failed"):
            self.publish()
        self.assertEqual(self.sleep.call_args_list, [call(5), call(10)])

    def test_move_after_last_upload_blocks_publication(self):
        def move(action):
            if action == "SHA256SUMS":
                self.api.sha = "b" * 40
        self.api.after.side_effect = move
        with self.assertRaisesRegex(release.Stop, "tag moved"):
            self.publish()
        self.assertEqual(self.api.writes, ["create", *files()])
        self.assertTrue(self.api.item["draft"])

    def test_duplicate_release_on_later_page(self):
        match = {"id": 42, "tag_name": TAG}
        first_page = [match] + [{"tag_name": "other"}] * 99
        self.request.side_effect = [{"sha": SHA}, first_page, [dict(match, id=43)]]
        with self.assertRaisesRegex(release.Stop, "Multiple releases"):
            self.publish()
        self.assertEqual(self.request.call_args, call("GET", BASE + "?per_page=100&page=2"))
        self.assertTrue(all(c.args[0] == "GET" for c in self.request.call_args_list))

    def test_redirected_upload_is_rejected(self):
        self.api.after.side_effect = lambda _: self.api.item.update(upload_url="https://invalid.example/")
        with self.assertRaisesRegex(release.Stop, "Unexpected upload endpoint"):
            self.publish()
        self.assertEqual(self.api.writes, ["create"])

    def test_lookup_interruption_does_not_repeat_an_accepted_upload(self):
        def request(method, path, *args, **kwargs):
            if self.api.writes == ["create", "veiltrium.sh"] and method == "GET":
                self.request.side_effect = self.api
                raise release.Temporary("HTTP 503")
            return self.api(method, path, *args, **kwargs)
        self.request.side_effect = request
        self.publish()
        self.assertEqual(self.api.writes, ["create", *files(), "publish"])
        self.sleep.assert_any_call(5)

    def test_bad_or_partial_uploads_stop_before_publication(self):
        for field in ({"state": "starter"}, {"name": "other"}, {"size": 0}, {"digest": None},
                      {"digest": "sha256:" + "0" * 64}, "duplicate"):
            with self.subTest(field=field):
                self.api = API()
                self.request.side_effect = self.api
                def tamper(action):
                    if action == "veiltrium.sh":
                        assets = self.api.item["assets"]
                        if field == "duplicate":
                            assets.append(assets[0])
                        else:
                            assets[0].update(field)
                        raise release.Temporary("HTTP 502")
                self.api.after.side_effect = tamper
                with self.assertRaises(release.Stop):
                    self.publish()
                self.assertEqual(self.api.writes, ["create", "veiltrium.sh"])

    def test_incomplete_public_release_and_foreign_metadata_are_read_only(self):
        self.publish()
        self.api.writes.clear()
        original = self.api.item
        for change in ({"body": "different"}, {"author": {"login": "other"}}, {"assets": []},
                       {"prerelease": True}, {"name": "other"}):
            with self.subTest(change=change):
                self.api.item = dict(original, **change)
                with self.assertRaises(release.Stop):
                    self.publish()
                self.assertEqual(self.api.writes, [])

    def test_manifest_matches_files_before_using_github(self):
        with tempfile.TemporaryDirectory() as tmp:
            for kind in ("installer", "panel"):
                expected = files(kind)
                for name, data in expected.items():
                    (Path(tmp) / name).write_bytes(data)
                self.assertEqual(release.files_for(kind, Path(tmp)), expected)
                (Path(tmp) / release.FILES[kind][0]).write_bytes(b"edited")
                with self.assertRaisesRegex(release.Stop, "SHA256SUMS"):
                    release.files_for(kind, Path(tmp))
        self.request.assert_not_called()


class Transport(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.dict(release.os.environ, GH_TOKEN="test-only"))
        self.https = self.enterContext(patch.object(http.client, "HTTPSConnection"))
        self.conn = self.https.return_value
        self.response = self.conn.getresponse.return_value
        self.headers = {}
        self.response.getheader.side_effect = self.headers.get
        self.response.read.return_value = b'{"ok":true}'

    def test_http_and_rate_limits(self):
        for status in (408, 429, 500, 502, 503, 504):
            self.response.status = status
            with self.assertRaises(release.Temporary):
                release.request("GET", BASE)
        for status in (301, 307, 400, 401, 403, 404, 409, 422, 501):
            self.response.status = status
            with self.assertRaises(release.Stop):
                release.request("GET", BASE)
        self.response.status = 403
        self.headers["Retry-After"] = "33"
        with self.assertRaises(release.Temporary) as result:
            release.request("GET", BASE)
        self.assertEqual(result.exception.wait, 33)
        self.headers.update({"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "150"})
        with patch.object(release.time, "time", return_value=100), self.assertRaises(release.Temporary) as result:
            release.request("GET", BASE)
        self.assertEqual(result.exception.wait, 51)
        for delay in ("121", "-1", "unknown"):
            self.headers["Retry-After"] = delay
            with self.assertRaises(release.Stop):
                release.request("GET", BASE)

    def test_transport_allowlist(self):
        for error in (TimeoutError(), ConnectionResetError(), http.client.RemoteDisconnected(),
                      socket.gaierror(socket.EAI_AGAIN, "temporary"), http.client.IncompleteRead(b"")):
            self.conn.request.side_effect = error
            with self.assertRaises(release.Temporary):
                release.request("GET", BASE)
        for error in (ssl.SSLCertVerificationError(), socket.gaierror(socket.EAI_NONAME, "permanent")):
            self.conn.request.side_effect = error
            with self.assertRaises(type(error)):
                release.request("GET", BASE)

    def test_fixed_upload_endpoint_and_binary_body(self):
        self.response.status = 201
        release.request("POST", BASE, b"binary", upload=True)
        self.https.assert_called_once_with("uploads.github.com", timeout=45)
        self.assertEqual(self.conn.request.call_args.args[2], b"binary")
        self.conn.close.assert_called_once()
