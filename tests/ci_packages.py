#!/usr/bin/env python3
"""Retry only network failures in CI package setup, never a build or a test."""
import os
import re
import subprocess
import sys
import time


COMMANDS = {
    "update": ["sudo", "apt-get", "-o", "Acquire::Retries=0", "--error-on=any", "-q", "update"],
    "browser": ["tests/browser/node_modules/.bin/playwright", "install-deps", "chromium"],
}
NETWORK = re.compile(
    r"Network is unreachable|Temporary failure resolving|Connection (?:timed out|reset by peer|refused)"
    r"|Could not connect to |Unable to connect to |(?:^|\s)(?:408|500|502|503|504)\s+(?:Request Time-?out|"
    r"Internal Server Error|Bad Gateway|Service Unavailable|Gateway Time-?out)", re.I | re.M)
UNSAFE = re.compile(
    r"NO_PUBKEY|BADSIG|EXPKEYSIG|GPG error|signature|not signed|unauthenticated|\bcertificate\b|\bTLS\b|"
    r"Hash Sum mismatch|unexpected size|(?:^|\s)4(?!08)\d\d +(?:Bad Request|Unauthorized|Forbidden|Not Found|"
    r"Proxy Authentication|Too Many Requests)|could not get lock|unable to acquire .*lock|"
    r"no space left|permission denied|unmet dependencies|unpacking |setting up |dpkg:", re.I | re.M)


def transient(output):
    if UNSAFE.search(output) or not NETWORK.search(output):
        return False
    # APT can report a missing Release file after a connection failure. Accept
    # it only for the exact source whose fetch failed for a network reason.
    failed = set()
    for source, reason in re.findall(r"^Err:\d+ (.+)\n[ \t]+(.+)$", output, re.M):
        if not NETWORK.search(reason):
            return False
        failed.add(source)
    for error in re.findall(r"^(?:E|Error): (.*)$", output, re.M):
        if error == "Installation process exited with code: 100":
            continue
        if error.startswith("Failed to fetch ") and NETWORK.search(error):
            failed.add(error)
            continue
        if error.startswith(("Some index files failed to download", "Unable to fetch some archives")):
            continue
        missing = re.fullmatch(r"The repository '(.+)' (?:no longer has|does not have) a Release file\.", error)
        if not missing or missing[1] not in failed:
            return False
    return bool(failed)


def setup(name):
    for attempt in range(1, 4):
        result = subprocess.run(COMMANDS[name], env=dict(os.environ, LC_ALL="C"),
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
        print(result.stdout, end="", flush=True)
        apt_failed = (result.returncode == 100 if name == "update" else
                      result.returncode == 1 and "Installation process exited with code: 100" in result.stdout)
        if not apt_failed or attempt == 3 or not transient(result.stdout):
            return result.returncode
        delay = 5 * attempt
        print(f"::warning::Network failure during {name} package setup. "
              f"Attempt {attempt + 1}/3 in {delay}s.", flush=True)
        time.sleep(delay)


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        sys.exit("Expected update or browser")
    sys.exit(setup(sys.argv[1]))
