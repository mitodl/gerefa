"""What a repo may declare."""

from pathlib import Path

import pytest

from gerefa.catalog import Catalog, load_catalog
from gerefa.config import load_settings
from gerefa.errors import GerefaError
from gerefa.registry import load_registry


def load(workspace: Path) -> Catalog:
    registry = load_registry(workspace / "registry.toml")
    return load_catalog(registry, load_settings("demo", registry))


@pytest.mark.parametrize(
    ("name", "body", "reason"),
    [
        ("nogroup run", 'run = "a:b"', "unknown group"),
        ("thing", 'run = "a:b"', "a name is a group"),
        ("thing Run", 'run = "a:b"', "a name is a group"),
        ("thing run", 'run = "import os"', "`run` must be"),
        ("thing run", 'run = "script:--with"', "needs the name"),
        ("thing run", 'run = "script:../helper"', "needs the name"),
        ("thing run", 'run = "a:b"\nproject = "../../elsewhere"', "inside the repo"),
        ("thing run", 'run = "a:b"\nnotakey = 1', "Extra inputs"),
        ("thing run", 'run = "a:b"\nenv = { mode = "single" }', "needs `allowed`"),
        (
            "thing run",
            'run = "a:b"\nenv = { mode = "single", allowed = ["staging"] }',
            "unknown environments",
        ),
        (
            "thing run",
            'run = "a:b"\nenv = { mode = "single", allowed = ["qa"], default = "production" }',
            "not in `allowed`",
        ),
        ("thing run", 'run = "a:b"\ncredentials = ["nope"]', "unknown credential"),
        (
            "thing run",
            'run = "a:b"\ncredentials = [{ name = "cluster", role = "admin" }]',
            "has no role",
        ),
        ("thing run", 'run = "a:b"\ncredentials = ["db"]', "follows --env"),
        (
            "thing run",
            'run = "a:b"\nenv = { mode = "all" }\ncredentials = ["db"]',
            "follows --env",
        ),
    ],
)
def test_bad_declaration_is_a_problem_and_does_not_hide_good_ones(
    workspace: Path, write_repo, name: str, body: str, reason: str
) -> None:
    write_repo(
        f'[tool.gerefa.commands."{name}"]\nhelp = "x"\neffect = "read"\n{body}\n'
        '[tool.gerefa.commands."thing good"]\nhelp = "x"\neffect = "read"\nrun = "a:b"\n'
    )
    catalog = load(workspace)
    assert list(catalog.commands) == ["thing good"]
    assert len(catalog.problems) == 1
    assert reason in catalog.problems[0].message


def test_effect_must_be_declared(workspace: Path, write_repo) -> None:
    write_repo('[tool.gerefa.commands."thing run"]\nhelp = "x"\nrun = "a:b"\n')
    assert not load(workspace).commands


def test_repo_needs_permission_for_a_group(workspace: Path, write_repo) -> None:
    write_repo(
        '[tool.gerefa.commands."secret read"]\nhelp = "x"\neffect = "read"\nrun = "a:b"\n',
        name="other",
    )
    catalog = load(workspace)
    assert not catalog.commands
    assert "can't add commands to group 'secret'" in catalog.problems[0].message


def test_first_repo_keeps_a_duplicate_name(workspace: Path, write_repo) -> None:
    declared = (
        '[tool.gerefa.commands."thing run"]\nhelp = "x"\neffect = "read"\nrun = "a:b"\n'
    )
    write_repo(declared)
    write_repo(declared, name="other")
    catalog = load(workspace)
    assert catalog.commands["thing run"].repo == "tools"
    assert "already declared by tools" in catalog.problems[0].message


@pytest.mark.parametrize("content", ["not toml [", "tool = 3", "[tool]\ngerefa = 3"])
def test_unreadable_manifest_is_a_problem(
    workspace: Path, write_repo, content: str
) -> None:
    repo = write_repo("")
    (repo / "pyproject.toml").write_text(content)
    catalog = load(workspace)
    assert [p.repo for p in catalog.problems] == ["tools"]


def test_longest_name_wins(workspace: Path, write_repo) -> None:
    entry = '[tool.gerefa.commands."{}"]\nhelp = "x"\neffect = "read"\nrun = "a:b"\n'
    write_repo(entry.format("thing run") + entry.format("thing run fast"))
    catalog = load(workspace)
    found = catalog.match(["thing", "run", "fast", "x"])
    assert found
    assert (found[0].name, found[1]) == ("thing run fast", ["x"])
    assert catalog.match(["thing"]) is None


def test_missing_checkouts_are_listed(workspace: Path) -> None:
    assert load(workspace).missing_repos == ["tools", "other"]


def test_a_broken_command_does_not_run_a_shorter_one(
    workspace: Path, write_repo
) -> None:
    entry = '[tool.gerefa.commands."{}"]\nhelp = "x"\neffect = "read"\nrun = "{}"\n'
    write_repo(
        entry.format("thing run", "a:b") + entry.format("thing run reset", "bad")
    )
    with pytest.raises(GerefaError, match="`thing run reset` in tools is broken"):
        load(workspace).match(["thing", "run", "reset"])
