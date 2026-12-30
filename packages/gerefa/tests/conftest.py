"""Fixtures for a small organization with one repo."""

import os
import pwd
import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

import pytest

REGISTRY = """
workspace_root = "/nonexistent"

[environments]
local = "Local"
qa = "QA"
production = "Production"

[repos]
tools = "https://example.com/tools"
other = "https://example.com/other"

[groups]
thing = { help = "Work on things", repos = ["tools", "other"] }
secret = { help = "Not for the other repo", repos = ["tools"] }

[services.db.environments]
qa = { host = "db.qa.example.com" }
production = { host = "db.example.com" }

[services.ci]
shared = { url = "https://ci.example.com" }

[credentials.db]
provider = "environment"
roles = ["readonly", "admin"]
default_role = "readonly"
settings = { DB_TOKEN = "DB_{environment}_{role}" }

[credentials.cluster]
provider = "environment"
environment = "production"
roles = ["developer"]
default_role = "developer"
settings = { CLUSTER_TOKEN = "CLUSTER_{environment}_{role}" }

[credentials.clash]
provider = "environment"
environment = "production"
roles = ["developer"]
default_role = "developer"
settings = { DB_TOKEN = "CLUSTER_{environment}_{role}" }

[credentials.vague]
provider = "environment"
roles = ["readonly"]
default_role = "readonly"
settings = { VAGUE_TOKEN = "ONE_TOKEN_FOR_EVERYTHING" }
"""

PROJECT = """
[project]
name = "{name}"
version = "0"
requires-python = ">=3.12"
"""

type Write = Callable[..., Path]


@pytest.fixture(autouse=True)
def home(
    tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch
) -> Path:
    """Keep every test away from the real home folder, which holds real logins."""
    folder = tmp_path_factory.mktemp("home")
    monkeypatch.setenv("HOME", str(folder))
    # uv would download its Python and packages again for each test.
    real = Path(os.path.expanduser("~" + pwd.getpwuid(os.getuid()).pw_name))
    monkeypatch.setenv(
        "UV_CACHE_DIR", os.environ.get("UV_CACHE_DIR", str(real / ".cache/uv"))
    )
    monkeypatch.setenv(
        "UV_PYTHON_INSTALL_DIR",
        os.environ.get("UV_PYTHON_INSTALL_DIR", str(real / ".local/share/uv/python")),
    )
    for name in (
        "XDG_CACHE_HOME",
        "XDG_CONFIG_HOME",
        "XDG_DATA_HOME",
        "VAULT_AWS_AUTH_ROLE",
        "VAULT_TOKEN_CACHE_DIR",
    ):
        monkeypatch.delenv(name, raising=False)
    return folder


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Point the command at an empty workspace with no personal settings."""
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "config"))
    monkeypatch.setenv("DEMO_WORKSPACE_ROOT", str(tmp_path / "work"))
    (tmp_path / "registry.toml").write_text(REGISTRY)
    (tmp_path / "work").mkdir()
    return tmp_path


@pytest.fixture
def write_repo(workspace: Path) -> Write:
    """Create a checkout that declares commands."""

    def write(commands: str, name: str = "tools", module: str = "") -> Path:
        repo = workspace / "work" / name
        repo.mkdir()
        (repo / "pyproject.toml").write_text(PROJECT.format(name=name) + commands)
        (repo / "task.py").write_text(module)
        return repo

    return write


@pytest.fixture
def demo(workspace: Path) -> Callable[..., subprocess.CompletedProcess[str]]:
    """Run the command line in a real process, as a person would."""
    code = (
        "import sys; from pathlib import Path; from gerefa import Distribution, run; "
        "run(Distribution('demo', Path(sys.argv.pop(1)), ('ORG_ROOT',)))"
    )

    def call(
        *tokens: str, cwd: Path = workspace, **extra: str
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                sys.executable,
                "-P",
                "-c",
                code,
                str(workspace / "registry.toml"),
                *tokens,
            ],
            env=os.environ | extra,
            cwd=cwd,
            capture_output=True,
            text=True,
            check=False,
            stdin=subprocess.DEVNULL,
        )

    return call
