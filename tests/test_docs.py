"""README and docs must match the version they ship with."""

import re
from pathlib import Path

import pytest
import typer

from falsealarm import __version__
from falsealarm.cli import app
from falsealarm.core.pipeline import PipelineManager

ROOT = Path(__file__).resolve().parents[1]
README = (ROOT / "README.md").read_text(encoding="utf-8")
DOCS = ["README.md", "docs/USAGE.md", "CONTRIBUTING.md"]


def _cli() -> tuple[set[str], set[str]]:
    options, commands = {"--help", "-h"}, set()

    def walk(command):
        for param in command.params:
            options.update(param.opts)
        for name, child in getattr(command, "commands", {}).items():
            commands.add(name)
            walk(child)

    walk(typer.main.get_command(app))
    return options, commands


def _commands(text: str):
    """Every `falsealarm ...` invocation inside a fenced shell block."""
    for language, block in re.findall(r"```(\w*)\n(.*?)```", text, re.S):
        if language == "python":
            continue
        for line in block.replace("\\\n", " ").splitlines():
            for call in re.findall(r"(?<!-t )\bfalsealarm ([^|#&]*)", line.split(" #")[0]):
                yield re.sub(r"'[^']*'|\"[^\"]*\"", "X", call)


def test_readme_describes_the_current_version():
    # Failing here means: rewrite the README for this release.
    assert f"## What's new in v{__version__}\n" in README
    # The version is part of the badge URL, so no image cache can show an old one.
    assert f"badge/pypi-v{__version__}-" in README


def test_changelog_has_the_current_version():
    assert f"## [{__version__}]" in (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")


@pytest.mark.parametrize("path", DOCS)
def test_documented_options_exist(path):
    options, commands = _cli()
    for call in _commands((ROOT / path).read_text(encoding="utf-8")):
        used = re.findall(r"(?:^|\s)(--?[A-Za-z][\w-]*)", call)
        assert set(used) <= options, call
        first = call.split()[0] if call.split() else "--help"
        assert first.startswith("-") or first in commands, call


def test_readme_module_table_is_complete():
    table = README.split("| Module | What it does |")[1].split("\n\n")[0]
    documented = set(re.findall(r"^\| `(\w+)` \|", table, re.M))
    from falsealarm.core.config import ScanConfig

    assert documented == set(PipelineManager(ScanConfig()).depth_profiles["insane"])


def test_readme_python_example_runs(monkeypatch, capsys):
    from falsealarm import AsyncEngine

    async def get(self, url, **_):
        return {"url": url, "status": 200, "headers": {"Server": "nginx"}, "body": "", "error": None}

    monkeypatch.setattr(AsyncEngine, "get", get)
    code = re.search(r"```python\n(.*?)```", README, re.S).group(1)
    exec(compile(code, "README.md", "exec"), {"__name__": "readme"})
    assert "Nginx" in capsys.readouterr().out


def test_readme_links_work_on_pypi():
    # PyPI renders the README without the repository around it.
    links = re.findall(r"\]\(([^)]+)\)|(?:src|href)=\"([^\"]+)\"", README)
    assert all(link.startswith(("https://", "#")) for pair in links for link in pair if link)
