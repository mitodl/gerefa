"""Running a repo's command, mostly through a real `uv run` process."""

import json
import subprocess
from pathlib import Path

import pytest

from gerefa import dispatch
from gerefa.catalog import Command, CommandSpec
from gerefa.config import Settings
from gerefa.credentials import Credential, CredentialRequest
from gerefa.registry import load_registry

SHOW = """
import json, os, sys

def main():
    keep = ("GEREFA_", "DB_", "CLUSTER_", "ORG_ROOT", "VIRTUAL_ENV_SEEN")
    print(json.dumps({"argv": sys.argv, "cwd": os.getcwd(),
        "env": {k: v for k, v in os.environ.items() if k.startswith(keep)}}))

def fail():
    print("to stderr", file=sys.stderr)
    return 7

def text():
    return "done"

async def later():
    print("ran")
    return 5
"""


@pytest.fixture
def declare(write_repo):
    """Declare one command and lock the repo."""

    def write(body: str, module: str = SHOW) -> Path:
        repo = write_repo(
            f'[tool.gerefa.commands."thing run"]\nhelp = "Run it"\n{body}\n',
            module=module,
        )
        # An unpackaged project isn't importable, so make the module visible.
        (repo / "pyproject.toml").write_text(
            (repo / "pyproject.toml").read_text()
            + '\n[build-system]\nrequires = ["uv_build"]\nbuild-backend = "uv_build"\n'
            + '[tool.uv.build-backend]\nmodule-name = "task"\nmodule-root = ""\n'
        )
        (repo / "task").mkdir()
        (repo / "task.py").rename(repo / "task" / "__init__.py")
        subprocess.run(["uv", "lock", "-q", "--project", repo], check=True)
        return repo

    return write


def seen(result: subprocess.CompletedProcess[str]) -> dict:
    assert result.returncode == 0, result.stderr
    return json.loads(result.stdout)


def test_exit_code_and_streams_pass_through(declare, demo) -> None:
    declare('run = "task:fail"\neffect = "read"')
    result = demo("thing", "run")
    assert result.returncode == 7
    assert result.stdout == ""
    assert "to stderr" in result.stderr


def test_a_function_that_returns_text_succeeds(declare, demo) -> None:
    declare('run = "task:text"\neffect = "read"')
    assert demo("thing", "run").returncode == 0


def test_arguments_and_directory_are_the_callers(
    declare, demo, workspace: Path
) -> None:
    (workspace / "json.py").write_text(
        "raise SystemExit('imported from the current directory')"
    )
    declare('run = "task:main"\neffect = "read"\nargs = ["first"]')
    data = seen(demo("thing", "run", "--flag", "a b", "--", "--env", "x"))
    assert data["argv"] == ["thing run", "first", "--flag", "a b", "--", "--env", "x"]
    assert data["cwd"] == str(workspace)
    assert data["env"]["ORG_ROOT"] == str(workspace / "work")


def test_environment_and_credential_environment_are_separate(declare, demo) -> None:
    declare(
        'run = "task:main"\neffect = "read"\nargs = ["--host-for={target}"]\n'
        'credentials = ["db", "cluster"]\n'
        'env = { mode = "single", allowed = ["qa", "production"], default = "qa" }'
    )
    result = demo(
        "thing",
        "run",
        DB_QA_READONLY="qa-secret",
        CLUSTER_PRODUCTION_DEVELOPER="prod-secret",
    )
    data = seen(result)
    assert data["argv"][1:] == ["--host-for=qa"]
    assert data["env"]["GEREFA_ENV"] == "qa"
    assert data["env"]["DB_TOKEN"] == "qa-secret"
    assert data["env"]["CLUSTER_TOKEN"] == "prod-secret"
    context = json.loads(data["env"]["GEREFA_CONTEXT"])
    assert (
        context["environments"]["target"]["services"]["db"]["host"]
        == "db.qa.example.com"
    )
    assert context["shared"]["ci"]["url"] == "https://ci.example.com"
    assert "target: qa" in result.stderr
    assert (
        "db from qa as readonly, cluster from production as developer" in result.stderr
    )
    assert "secret" not in result.stderr


def test_pair_gets_a_credential_for_each_side(declare, demo) -> None:
    declare(
        'run = "task:main"\neffect = "write"\ncredentials = ["db"]\n'
        'env = { mode = "pair", allowed = ["qa", "production"] }'
    )
    tokens = {"DB_QA_READONLY": "a", "DB_PRODUCTION_READONLY": "b"}
    data = seen(demo("thing", "run", "--from", "qa", "--to=production", **tokens))
    assert data["env"]["GEREFA_ENV_FROM"] == "qa"
    assert data["env"]["GEREFA_ENV_TO"] == "production"
    assert (data["env"]["DB_TOKEN_FROM"], data["env"]["DB_TOKEN_TO"]) == ("a", "b")
    assert "DB_TOKEN" not in data["env"]


def test_all_mode_describes_every_environment(declare, demo) -> None:
    declare('run = "task:main"\neffect = "read"\nenv = { mode = "all" }')
    context = json.loads(seen(demo("thing", "run"))["env"]["GEREFA_CONTEXT"])
    assert list(context["environments"]) == ["local", "qa", "production"]


def test_data_environment_is_separate(declare, demo) -> None:
    declare(
        'run = "task:main"\neffect = "read"\n'
        'env = { mode = "single", allowed = ["local"], default = "local", '
        'data_allowed = ["qa", "production"], data_default = "qa" }'
    )
    data = seen(demo("thing", "run", "--data-env", "production"))
    assert data["env"]["GEREFA_ENV"] == "local"
    assert data["env"]["GEREFA_ENV_DATA"] == "production"


@pytest.mark.parametrize(
    ("env", "tokens", "reason"),
    [
        ('{ mode = "none" }', ["--env", "qa"], "doesn't take --env"),
        ('{ mode = "all" }', ["--env=qa"], "doesn't take --env"),
        ('{ mode = "single", allowed = ["qa"] }', [], "--env is required: qa"),
        ('{ mode = "single", allowed = ["qa"] }', ["--env", "production"], "can't be"),
        ('{ mode = "single", allowed = ["qa"] }', ["--env"], "needs a value"),
        (
            '{ mode = "single", allowed = ["qa"] }',
            ["--env=qa", "--env=qa"],
            "given twice",
        ),
        (
            '{ mode = "pair", allowed = ["qa"] }',
            ["--from=qa", "--to=qa"],
            "must be different",
        ),
    ],
)
def test_wrong_environment_options_exit_2(
    write_repo, demo, env: str, tokens: list[str], reason: str
) -> None:
    write_repo(
        '[tool.gerefa.commands."thing run"]\nhelp = "x"\nrun = "task:main"\n'
        f'effect = "read"\nenv = {env}\n'
    )
    result = demo("thing", "run", *tokens)
    assert result.returncode == 2
    assert reason in result.stderr


def test_missing_credential_stops_the_command(write_repo, demo) -> None:
    write_repo(
        '[tool.gerefa.commands."thing run"]\nhelp = "x"\nrun = "task:main"\n'
        'effect = "read"\ncredentials = ["cluster"]\n'
    )
    result = demo("thing", "run")
    assert result.returncode == 2
    assert "needs these variables: CLUSTER_PRODUCTION_DEVELOPER" in result.stderr


def test_help_needs_no_environment_or_credential(declare, demo) -> None:
    declare(
        'run = "task:main"\neffect = "read"\ncredentials = ["db"]\n'
        'env = { mode = "single", allowed = ["qa"] }'
    )
    data = seen(demo("thing", "run", "--help"))
    assert data["argv"] == ["thing run", "--help"]
    assert "GEREFA_ENV" not in data["env"]


def test_destructive_commands_preview_unless_applied(declare, demo) -> None:
    declare('run = "task:main"\neffect = "destructive"')
    # An outer run's setting must not turn a preview into the real thing.
    assert seen(demo("thing", "run", GEREFA_APPLY="1"))["env"]["GEREFA_APPLY"] == "0"
    assert seen(demo("thing", "run", "--", "--apply"))["env"]["GEREFA_APPLY"] == "0"
    data = seen(demo("thing", "run", "--apply"))
    assert data["env"]["GEREFA_APPLY"] == "1"
    assert data["argv"][1:] == ["--apply"]


def test_an_outer_runs_environment_does_not_leak(declare, demo) -> None:
    declare('run = "task:main"\neffect = "read"')
    data = seen(demo("thing", "run", GEREFA_ENV="production", GEREFA_APPLY="1"))
    assert "GEREFA_ENV" not in data["env"]
    assert "GEREFA_APPLY" not in data["env"]


def test_a_command_gets_the_role_it_asked_for(declare, demo) -> None:
    declare(
        'run = "task:main"\neffect = "read"\n'
        'credentials = [{ name = "db", role = "admin" }]\n'
        'env = { mode = "single", allowed = ["qa"], default = "qa" }'
    )
    data = seen(demo("thing", "run", DB_QA_READONLY="low", DB_QA_ADMIN="high"))
    assert data["env"]["DB_TOKEN"] == "high"


@pytest.mark.parametrize(
    ("credentials", "reason"),
    [
        ('["db", "clash"]', "both set DB_TOKEN"),
        ('["vague"]', "must contain {environment}"),
    ],
)
def test_ambiguous_credentials_stop_the_command(
    write_repo, demo, credentials: str, reason: str
) -> None:
    write_repo(
        '[tool.gerefa.commands."thing run"]\nhelp = "x"\nrun = "task:main"\neffect = "read"\n'
        f"credentials = {credentials}\n"
        'env = { mode = "single", allowed = ["qa"], default = "qa" }\n'
    )
    result = demo("thing", "run", DB_QA_READONLY="a", CLUSTER_PRODUCTION_DEVELOPER="b")
    assert result.returncode == 2
    assert reason in result.stderr


def test_help_never_applies(declare, demo) -> None:
    declare('run = "task:main"\neffect = "destructive"')
    assert seen(demo("thing", "run", "--apply", "-h"))["env"]["GEREFA_APPLY"] == "0"


def test_a_coroutine_runs(declare, demo) -> None:
    declare('run = "task:later"\neffect = "read"')
    result = demo("thing", "run")
    assert (result.stdout, result.returncode) == ("ran\n", 5)


def test_console_script_ignores_the_callers_directory(
    declare, demo, workspace: Path
) -> None:
    repo = declare('run = "script:tool.py"\neffect = "read"\nargs = ["first"]')
    manifest = repo / "pyproject.toml"
    manifest.write_text(
        manifest.read_text() + '[project.scripts]\n"tool.py" = "task:main"\n'
    )
    (workspace / "tool.py").write_text("raise SystemExit('ran the decoy')")
    data = seen(demo("thing", "run", "x"))
    assert data["argv"] == ["tool.py", "first", "x"]


def test_missing_uv_is_explained(write_repo, demo) -> None:
    write_repo(
        '[tool.gerefa.commands."thing run"]\nhelp = "x"\nrun = "a:b"\neffect = "read"\n'
    )
    result = demo("thing", "run", PATH="/nonexistent")
    assert result.returncode == 2
    assert "can't run uv" in result.stderr


def test_an_earlier_login_in_the_shell_does_not_leak(workspace) -> None:
    class Provider:
        def get(self, request: CredentialRequest) -> Credential:
            return Credential({"DB_QA_HOST": "new"}, clears=("DB_*_HOST", "DB_TOKEN"))

        def expiry(self, request: CredentialRequest) -> None: ...

        def beside(self, request: CredentialRequest) -> None: ...

    spec = CommandSpec.model_validate(
        {
            "run": "a:b",
            "help": "x",
            "effect": "read",
            "env": {"mode": "single", "allowed": ["qa"], "default": "qa"},
            "credentials": ["db"],
        }
    )
    shell = {"DB_QA_HOST": "old", "DB_PRODUCTION_HOST": "p", "DB_TOKEN": "t", "DB": "x"}
    found = dispatch.prepare(
        Command("thing run", "tools", workspace, spec),
        [],
        load_registry(workspace / "registry.toml"),
        Settings(workspace_root=workspace),
        environ=shell,
        provider=lambda _: Provider(),
    )
    kept = {k: v for k, v in found.environ.items() if k.startswith("DB")}
    assert kept == {"DB_QA_HOST": "new", "DB": "x"}
    # It has work to do while the command runs.
    (work,) = found.works
    assert (work.provider, work.suffix, work.request.environment) == (
        "environment",
        "",
        "qa",
    )
