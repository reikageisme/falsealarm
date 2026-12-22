"""Release helper for .github/workflows/release.yml (standard library only).

plan   print `version=` and `release=` for $GITHUB_OUTPUT
notes  print the CHANGELOG section of the current version
"""

import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def find(pattern: str, path: str) -> str:
    match = re.search(pattern, (ROOT / path).read_text(encoding="utf-8"), re.M)
    if not match:
        sys.exit(f"::error file={path}::no version found")
    return match.group(1)


def current_version() -> str:
    version = find(r'^version = "([^"]+)"', "pyproject.toml")
    package = find(r'^__version__ = "([^"]+)"', "falsealarm/__init__.py")
    if version != package:
        sys.exit(f"::error::pyproject.toml has {version} but falsealarm/__init__.py has {package}")
    return version


def on_pypi(version: str) -> bool:
    try:
        with urllib.request.urlopen(f"https://pypi.org/pypi/falsealarm/{version}/json", timeout=30):
            return True
    except urllib.error.HTTPError as error:
        if error.code == 404:
            return False
        raise


def notes(version: str) -> str:
    changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    match = re.search(rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)", changelog, re.M | re.S)
    if not match or not match.group(1).strip():
        sys.exit(f"::error file=CHANGELOG.md::no section for {version}")
    return match.group(1).strip()


if __name__ == "__main__":
    version = current_version()
    if sys.argv[1:] == ["notes"]:
        print(notes(version))
    elif sys.argv[1:] == ["plan"]:
        release = os.environ.get("FORCE") == "true" or not on_pypi(version)
        if release:
            notes(version)  # fail early, before anything is published
        print(f"version={version}\nrelease={str(release).lower()}")
    else:
        sys.exit(__doc__)
