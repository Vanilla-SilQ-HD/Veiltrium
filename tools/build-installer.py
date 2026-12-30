#!/usr/bin/env python3
"""Build the single-file distribution. No network, timestamps or platform newlines."""
import argparse
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "installer"
DEST = ROOT / "veiltrium.sh"


def assemble():
    order = (SRC / "modules.txt").read_text(encoding="utf-8").splitlines()
    files = {path.relative_to(SRC).as_posix() for path in SRC.rglob("*.sh")}
    if len(set(order)) != len(order) or set(order) != files:
        raise ValueError(f"Check installer/modules.txt for duplicates or unmatched modules: {sorted(files ^ set(order))}")
    modules = []
    for name in order:
        text = (SRC / name).read_bytes()
        if b"\r" in text or not text.endswith(b"\n") or text.endswith(b"\n\n"):
            raise ValueError(f"{name}: expected LF and one final newline")
        modules.append(text)
    result = b"\n".join(modules)
    if not result.startswith(b"#!/usr/bin/env bash\n") or not result.endswith(b"# ==== VEILTRIUM END ====\n"):
        raise ValueError("Invalid installer boundaries")
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the checked-in installer differs")
    args = parser.parse_args()
    result = assemble()
    if args.check:
        if not DEST.exists() or DEST.read_bytes() != result:
            sys.exit("veiltrium.sh is out of sync. Run python3 tools/build-installer.py")
    elif not DEST.exists() or DEST.read_bytes() != result:
        DEST.write_bytes(result)


if __name__ == "__main__":
    main()
