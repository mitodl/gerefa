"""Personal settings: built-in defaults, then the config file, then variables."""

import os
import tomllib
from collections.abc import Mapping, Sequence
from pathlib import Path

from pydantic import Field, ValidationError, field_validator

from gerefa.errors import GerefaError
from gerefa.registry import Model, Registry


class Settings(Model):
    """Settings a person can change."""

    workspace_root: Path
    # Checkouts that don't sit directly under workspace_root.
    repos: dict[str, Path] = Field(default_factory=dict)

    # What `doctor` checks and `setup` installs when no profile is given.
    profiles: list[str] = Field(default_factory=list)

    @field_validator("workspace_root")
    @classmethod
    def _absolute(cls, value: Path) -> Path:
        return value.expanduser().absolute()

    def checkout(self, repo: str) -> Path:
        """Return where a repo is, or would be, checked out."""
        path = self.repos.get(repo, self.workspace_root / repo)
        return path.expanduser().absolute()


def config_path(name: str, environ: Mapping[str, str]) -> Path:
    """Return the config file's location."""
    base = environ.get("XDG_CONFIG_HOME") or Path.home() / ".config"
    return Path(base) / name / "config.toml"


def load_settings(
    name: str,
    registry: Registry,
    workspace_variables: Sequence[str] = (),
    environ: Mapping[str, str] = os.environ,
) -> Settings:
    """Combine the layers. A later layer replaces an earlier one."""
    values: dict[str, object] = {"workspace_root": registry.workspace_root}
    path = config_path(name, environ)
    try:
        if path.exists():
            values |= tomllib.loads(path.read_text("utf-8"))
        for variable in (*workspace_variables, f"{name.upper()}_WORKSPACE_ROOT"):
            if value := environ.get(variable):
                values["workspace_root"] = value
        return Settings.model_validate(values)
    except (OSError, tomllib.TOMLDecodeError, ValidationError) as error:
        msg = f"invalid settings (config file {path}): {error}"
        raise GerefaError(msg) from error
