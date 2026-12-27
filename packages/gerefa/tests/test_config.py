"""Settings layers and registry validation."""

from pathlib import Path

import pytest

from gerefa.config import load_settings
from gerefa.errors import GerefaError
from gerefa.registry import load_registry


def test_later_layers_win(workspace: Path) -> None:
    registry = load_registry(workspace / "registry.toml")
    environ = {"XDG_CONFIG_HOME": str(workspace / "config")}

    def root(**extra: str) -> Path:
        return load_settings(
            "demo", registry, ("ORG_ROOT",), environ | extra
        ).workspace_root

    assert root() == Path("/nonexistent")
    config = workspace / "config" / "demo" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text('workspace_root = "/file"\nrepos = { tools = "/elsewhere/t" }')
    assert root() == Path("/file")
    assert root(ORG_ROOT="/org") == Path("/org")
    assert root(ORG_ROOT="/org", DEMO_WORKSPACE_ROOT="/own") == Path("/own")

    settings = load_settings("demo", registry, (), environ)
    assert settings.checkout("tools") == Path("/elsewhere/t")
    assert settings.checkout("other") == Path("/file/other")


def test_unknown_setting_is_an_error(workspace: Path) -> None:
    config = workspace / "config" / "demo" / "config.toml"
    config.parent.mkdir(parents=True)
    config.write_text('workspce_root = "/typo"')
    with pytest.raises(GerefaError, match="workspce_root"):
        load_settings("demo", load_registry(workspace / "registry.toml"))


@pytest.mark.parametrize(
    ("old", "new", "reason"),
    [
        ('repos = ["tools"]', 'repos = ["gone"]', "unknown repos"),
        (
            "[services.db.environments]\nqa",
            "[services.db.environments]\nqaa",
            "unknown environments",
        ),
        ('environment = "production"', 'environment = "prod"', "unknown environment"),
        ('local = "Local"', 'target = "Reserved"', "reserved"),
        ('default_role = "developer"', 'default_role = "admin"', "not in roles"),
        ("shared = {", "environments = {}\n# {", "set either"),
    ],
)
def test_registry_references_are_checked(
    workspace: Path, old: str, new: str, reason: str
) -> None:
    path = workspace / "registry.toml"
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))
    with pytest.raises(GerefaError, match=reason):
        load_registry(path)
