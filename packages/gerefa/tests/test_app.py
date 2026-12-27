"""Help, the catalog output, and the rule that the core holds no organization data."""

import json
import re
from pathlib import Path

import gerefa

ENTRY = '[tool.gerefa.commands."thing run"]\nhelp = "Run it"\neffect = "write"\nrun = "task:main"\n'


def test_help_lists_groups_without_running_repo_code(
    write_repo, demo, workspace: Path
) -> None:
    write_repo(ENTRY, module="raise SystemExit('repo code was imported')")
    result = demo("--help")
    assert result.returncode == 0
    assert "Work on things" in result.stdout
    assert "Not for the other repo" in result.stdout
    group = demo("thing", "--help")
    assert "Run it" in group.stdout
    assert "More commands may be in other" in group.stdout
    assert not (workspace / "work" / "tools" / ".venv").exists()


def test_parent_command_keeps_its_help(write_repo, demo) -> None:
    longer = ENTRY.replace("thing run", "thing run fast").replace("Run it", "Faster")
    write_repo(longer + ENTRY)
    assert "Run it" in demo("thing", "--help").stdout


def test_commands_json(write_repo, demo) -> None:
    write_repo(ENTRY)
    result = demo("commands", "--json")
    data = json.loads(result.stdout)
    assert result.returncode == 0
    assert data["missing_repos"] == ["other"]
    assert data["commands"][0]["name"] == "thing run"
    assert data["commands"][0]["effect"] == "write"


def test_commands_exits_1_when_a_declaration_is_broken(write_repo, demo) -> None:
    write_repo(ENTRY.replace("task:main", "nope"))
    result = demo("commands", "--json")
    assert result.returncode == 1
    assert json.loads(result.stdout)["problems"][0]["repo"] == "tools"


def test_unknown_command_exits_2(demo) -> None:
    assert demo("bogus").returncode == 2


def test_core_holds_no_organization_data() -> None:
    source = Path(gerefa.__file__).parent
    pattern = re.compile(r"\bmit\b|mitol|mitodl|odl\.|\bol[-_]", re.IGNORECASE)
    found = [
        f"{path.name}:{number}"
        for path in source.rglob("*.py")
        for number, line in enumerate(path.read_text().splitlines(), 1)
        if pattern.search(line)
    ]
    assert not found
