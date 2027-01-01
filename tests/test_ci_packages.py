"""Network recovery in CI must never retry tests or package integrity failures."""
import subprocess
import unittest
from unittest.mock import call, patch

import ci_packages as ci


SOURCE = "https://packages.microsoft.com/ubuntu/24.04/prod noble Release"
OFFLINE = (f"Err:6 {SOURCE}\n"
           "  Cannot initiate the connection to packages.microsoft.com:443 - connect (101: Network is unreachable)\n"
           "Reading package lists...\n"
           f"E: The repository '{SOURCE}' no longer has a Release file.\n")
BROWSER = OFFLINE + "Failed to install browser dependencies\nError: Installation process exited with code: 100\n"


class Packages(unittest.TestCase):
    def setUp(self):
        self.sleep = self.enterContext(patch.object(ci.time, "sleep"))
        self.run = self.enterContext(patch.object(ci.subprocess, "run"))
        self.enterContext(patch("builtins.print"))

    def test_browser_recovers_once(self):
        self.run.side_effect = [subprocess.CompletedProcess([], 1, BROWSER),
                                subprocess.CompletedProcess([], 0, "OK")]
        self.assertEqual(ci.setup("browser"), 0)
        self.sleep.assert_called_once_with(5)
        self.assertEqual(self.run.call_count, 2)
        for invocation in self.run.call_args_list:
            self.assertEqual(invocation.args[0], ["tests/browser/node_modules/.bin/playwright", "install-deps", "chromium"])
            self.assertEqual(invocation.kwargs["env"]["LC_ALL"], "C")

    def test_update_is_bounded_and_preserves_failure(self):
        self.run.return_value = subprocess.CompletedProcess([], 100, OFFLINE)
        self.assertEqual(ci.setup("update"), 100)
        self.assertEqual(self.run.call_count, 3)
        self.assertEqual(self.sleep.call_args_list, [call(5), call(10)])
        self.assertIn("--error-on=any", self.run.call_args.args[0])

    def test_network_errors(self):
        for error in ("Temporary failure resolving 'host'", "Connection timed out", "503  Service Unavailable",
                      "Could not connect to host:443", "502 Bad Gateway", "Connection reset by peer"):
            with self.subTest(error=error):
                self.assertTrue(ci.transient(f"E: Failed to fetch https://host/file  {error}\n"
                                             "E: Some index files failed to download."))

    def test_mixed_errors_and_unknown_exits_stop_immediately(self):
        for extra in ("GPG error: NO_PUBKEY", "Bad signature", "E: Repository is not signed",
                      "Hash Sum mismatch", "Certificate verification failed", "TLS handshake failed",
                      "E: The repository 'another Release' no longer has a Release file.", "E: Malformed entry",
                      "Error: Unable to locate package", "Error: Missing Signed-By",
                      "Err:7 https://host/resource\n  404 Not Found", "403 Forbidden", "dpkg: error",
                      "Unpacking libnss3", "Setting up fonts", "Unable to acquire the dpkg frontend lock"):
            with self.subTest(extra=extra):
                self.assertFalse(ci.transient(BROWSER + extra))
        for code, output in [(1, OFFLINE), (2, BROWSER), (-15, BROWSER),
                             (1, BROWSER.replace("Network is unreachable", "404 Not Found"))]:
            with self.subTest(code=code):
                self.run.return_value = subprocess.CompletedProcess([], code, output)
                self.assertEqual(ci.setup("browser"), code)
        self.sleep.assert_not_called()
        self.assertFalse(ci.transient("Network is unreachable"))
        self.assertEqual(set(ci.COMMANDS), {"browser", "update"})
