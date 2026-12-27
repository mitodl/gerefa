"""The shipped data loads, and the command starts."""

import re

import pytest

from gerefa.app import main
from gerefa.registry import load_registry
from ol_cli import DISTRIBUTION


def test_registry_is_valid() -> None:
    registry = load_registry(DISTRIBUTION.registry)
    assert list(registry.environments) == ["local", "ci", "qa", "production"]


def test_help_lists_every_group(
    monkeypatch: pytest.MonkeyPatch, tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("OL_WORKSPACE_ROOT", str(tmp_path))
    with pytest.raises(SystemExit) as stop:
        main(DISTRIBUTION, ["--help"])
    assert not stop.value.code
    shown = capsys.readouterr().out
    for group in load_registry(DISTRIBUTION.registry).groups:
        assert re.search(rf"^\W*{group}\s", shown, re.MULTILINE)
