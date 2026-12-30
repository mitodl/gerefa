"""`doctor` and `setup`, on a pretend machine where every program is a fake."""

import io
import json
import os
import shutil
import socket
import subprocess
import sys
from pathlib import Path

import pytest
from run_command import run_command

from gerefa import doctor, machine, setup
from gerefa.credentials import EnvironmentProvider
from gerefa.errors import GerefaError, NotLoggedInError, UsageError
from gerefa.machine import Platform
from gerefa.registry import Profile, load_registry, version_parts

REGISTRY = """
workspace_root = "~/work"
groups = {{}}
environments = {{ qa = "QA" }}
[repos]
app = "{origin}"
[credentials.db]
provider = "environment"
roles = ["reader"]
default_role = "reader"
settings = {{ DB = "DB_{{environment}}_{{role}}" }}
[machine]
docker_memory_gb = 12
root_certificate = "~/ca.pem"
stack_setup = "Run the stack's setup"
[machine.docker_packages]
debian-12 = []
debian = ["docker.io"]
[machine.tools]
old = {{ version = "5.9.0", minimum = "5.9" }}
fine = {{ version = "10.0", minimum = "9.0" }}
gone = {{ version = "1.2.3", mise = "gone-cli" }}
sys = {{ package = "sys-tools" }}
[profiles.web]
tools = ["old", "fine", "sys"]
repos = ["app"]
docker = true
hosts = ["one.example.com"]
next_steps = ["Start it"]
[profiles.ops]
tools = ["fine", "gone"]
credentials = [{{ name = "db", environment = "qa" }}]
"""
# Records each call. As `mise install`, it creates the tools as shims.
RECORDER = f"""#!{sys.executable}
import json, os, pathlib, sys
name = pathlib.Path(sys.argv[0]).name
with open(os.environ["CALLS"], "a") as log:
    log.write(json.dumps([name, *sys.argv[1:]]) + "\\n")
if name == "mise" and sys.argv[1] == "ls":
    print(os.environ.get("MISE_ROWS", "[]"))
elif name == "mise":
    shims = pathlib.Path(os.environ["MISE_DATA_DIR"]) / "shims"
    shims.mkdir(parents=True, exist_ok=True)
    for word in sys.argv[2:]:
        tool, version = word.split("@")
        shim = shims / tool.removesuffix("-cli")
        shim.write_text(f"#!/bin/sh\\necho {{version}}\\n")
        shim.chmod(0o755)
if name == "uv" and "--dry" in sys.argv:
    print(os.environ["PLAN"])
"""
DOCKER = """#!/bin/sh
if [ "$1" = compose ]; then echo 5.0.0; elif [ "$3" = "{{{{.ServerVersion}}}}" ]; then echo '{version}'; else echo '{info}'; fi
"""
NO_CHANGE = '{"plan": [{"name": "x", "hosts_with_change": [], "hosts_with_conditional_change": []}]}'
CHANGE = NO_CHANGE.replace("[]", '["@local"]', 1).replace('"x"', '"Install git"')


class Computer:
    """The pretend machine."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.bin = root / "bin"
        self.bin.mkdir()

    def add(self, name: str, text: str) -> None:
        (self.bin / name).write_text(text)
        (self.bin / name).chmod(0o755)

    def says(self, name: str, text: str) -> None:
        self.add(name, f"#!/bin/sh\necho '{text}'\n")

    def calls(self, name: str) -> list[list[str]]:
        path = self.root / "calls"
        lines = path.read_text().splitlines() if path.exists() else []
        return [c for c in map(json.loads, lines) if c[0] == name]

    def run(self, *tokens: str, interactive: bool = False) -> object:
        registry = load_registry(self.root / "registry.toml")
        return run_command(registry, *tokens, interactive=interactive)

    def checks(self, capsys: pytest.CaptureFixture[str], *profiles: str) -> dict:
        self.run("doctor", *(f"--profile={p}" for p in profiles), "--json")
        rows = json.loads(capsys.readouterr().out)["checks"]
        return {row["name"]: row for row in rows}


@pytest.fixture
def computer(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Computer:
    git = str(shutil.which("git"))
    origin = tmp_path / "origin"
    for words in (
        ["init", "-q", str(origin)],
        ["-C", str(origin), "add", "."],
        ["-C", str(origin), "commit", "-qm", "x", "--no-gpg-sign"],
    ):
        if "add" in words:
            (origin / "prek.toml").touch()
        identity = ["-c", "user.name=x", "-c", "user.email=x@example.com"]
        subprocess.run([git, *identity, *words], check=True)
    (tmp_path / "registry.toml").write_text(REGISTRY.format(origin=origin))
    found = Computer(tmp_path)
    for name in ("mise", "uv", "prek"):
        found.add(name, RECORDER)
    for name in ("git", "sh"):
        (found.bin / name).symlink_to(str(shutil.which(name)))
    found.says("old", "old v5.8.3")
    found.says("fine", "fine 10.0")
    found.says("sys", "1")
    found.add("docker", DOCKER.format(version="29", info='{"MemTotal": 16000000000}'))
    for name in list(os.environ):
        if name.startswith(("MISE_", "XDG_", "DEMO_", "GIT_")) or name == "CI":
            monkeypatch.delenv(name)
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("PATH", str(found.bin))
    monkeypatch.setenv("MISE_DATA_DIR", str(tmp_path / "mise"))
    monkeypatch.setenv("CALLS", str(tmp_path / "calls"))
    monkeypatch.setenv("PLAN", NO_CHANGE)
    monkeypatch.setattr(Platform, "here", lambda: Platform(("ubuntu", "debian")))
    monkeypatch.setattr(doctor, "CA_BUNDLES", [tmp_path / "bundle"])
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *_: [(2, 1, 6, "", ("127.0.0.1", 0))]
    )
    return found


def installs(computer: Computer) -> list[list[str]]:
    return [c[2:] for c in computer.calls("mise") if c[1] == "install"]


def test_versions_compare_by_number() -> None:
    assert version_parts("5.10") > version_parts("5.9.1")
    assert version_parts("5.9.0") == version_parts("5.9")


def test_profiles_combine_without_repeats() -> None:
    one = Profile(tools=["a", "b"], docker=True)
    two = Profile(tools=["b", "c"])
    both = Profile.combine([one, two])
    assert both.tools == ["a", "b", "c"]
    assert both.docker


@pytest.mark.parametrize(
    ("text", "release", "manager", "wsl"),
    [
        ('ID=ubuntu\nID_LIKE=debian\nVERSION="24"', "6.8-generic", "apt", False),
        ("ID=debian", "6.18-microsoft-standard-WSL2", "apt", True),
        ("ID=manjaro\nID_LIKE=arch", "6.8", "pacman", False),
        ('ID="fedora"', "6.8", None, False),
    ],
)
def test_platform(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    text: str,
    release: str,
    manager: str | None,
    wsl: bool,
) -> None:
    (tmp_path / "os-release").write_text(text)
    monkeypatch.setattr(machine, "OS_RELEASE", tmp_path / "os-release")
    monkeypatch.setattr(machine.platform, "system", lambda: "Linux")
    monkeypatch.setattr(machine.platform, "release", lambda: release)
    here = Platform.here()
    assert (here.manager, here.wsl) == (manager, wsl)


def test_doctor_reports_what_is_wrong(computer: Computer, capsys) -> None:
    found = computer.checks(capsys, "web", "ops")
    assert found["old"]["detail"] == "5.8.3 is too old. It needs 5.9 or newer"
    assert found["old"]["fix"] == "demo setup --profile web --profile ops"
    assert found["fine"]["state"] == "ok"
    assert found["gone"]["detail"] == "not installed"
    assert found["app"]["state"] == "problem"
    assert found["local certificate"]["fix"] == "Run the stack's setup"
    assert found["db login"]["state"] == "warning"
    assert found["docker"]["state"] == "ok"


def test_doctor_exit_code(computer: Computer) -> None:
    assert computer.run("doctor", "--profile", "web") == 1
    assert computer.run("doctor", "--profile", "ops") == 1
    computer.says("gone", "1.2.3")
    # Not being logged in is only a warning.
    assert computer.run("doctor", "--profile", "ops") == 0


def test_doctor_reads_profiles_from_settings(computer: Computer, capsys) -> None:
    with pytest.raises(UsageError, match="--profile is required: web, ops"):
        computer.run("doctor")
    with pytest.raises(UsageError, match="no profile 'nope'"):
        computer.run("doctor", "--profile", "nope")
    (computer.root / ".config" / "demo").mkdir(parents=True)
    settings = computer.root / ".config" / "demo" / "config.toml"
    settings.write_text('profiles = ["ops"]')
    assert "gone" in computer.checks(capsys)


def test_doctor_docker(computer: Computer, capsys) -> None:
    computer.add("docker", DOCKER.format(version="29", info='{"MemTotal": 8000000000}'))
    assert computer.checks(capsys, "web")["docker"]["state"] == "warning"
    # The client answers even when it can't reach the server.
    down = '{"MemTotal": 0, "ServerErrors": ["permission denied"]}'
    computer.add("docker", DOCKER.format(version="29", info=down))
    found = computer.checks(capsys, "web")["docker"]
    assert found["state"] == "problem"
    assert "permission denied" in found["detail"]


def test_doctor_certificate(computer: Computer, capsys) -> None:
    pem = "-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\n"
    (computer.root / "ca.pem").write_text(pem)
    (computer.root / "bundle").write_text("other\n")
    assert computer.checks(capsys, "web")["local certificate"]["state"] == "problem"
    (computer.root / "bundle").write_text(f"other\n{pem}")
    assert computer.checks(capsys, "web")["local certificate"]["state"] == "ok"


def test_doctor_hosts(computer: Computer, capsys, monkeypatch) -> None:
    assert computer.checks(capsys, "web")["hosts"]["state"] == "ok"
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *_: [(2, 1, 6, "", ("192.0.2.1", 0))]
    )
    assert computer.checks(capsys, "web")["hosts"]["state"] == "problem"


@pytest.mark.parametrize(
    ("conf", "warned"),
    [("[network]\ngenerateHosts = false\n", False), ("[boot]\nsystemd = true\n", True)],
)
def test_doctor_on_wsl(
    computer: Computer, capsys, monkeypatch, conf: str, warned: bool
) -> None:
    monkeypatch.setattr(Platform, "here", lambda: Platform(("debian",), wsl=True))
    (computer.root / "wsl.conf").write_text(conf)
    (computer.root / "hosts").write_text("# 127.0.0.1 one.example.com\n")
    monkeypatch.setattr(doctor, "WSL_CONF", computer.root / "wsl.conf")
    monkeypatch.setattr(doctor, "WINDOWS_HOSTS", computer.root / "hosts")
    found = computer.checks(capsys, "web")
    assert ("wsl.conf" in found) == warned
    assert "one.example.com" in found["Windows hosts"]["detail"]


def test_setup_changes_nothing_without_a_yes(
    computer: Computer, capsys, monkeypatch
) -> None:
    monkeypatch.setenv("PLAN", CHANGE)
    (computer.bin / "sys").unlink()
    with pytest.raises(UsageError, match="nothing was changed"):
        computer.run("setup", "--profile", "web")
    monkeypatch.setattr(sys, "stdin", io.StringIO("no\n"))
    with pytest.raises(UsageError, match="nothing was changed"):
        computer.run("setup", "--profile", "web", interactive=True)
    plan = capsys.readouterr().out
    assert "- Install git (with sudo)" in plan
    assert "- Install with mise: old 5.9.0" in plan
    assert "- Clone " in plan
    assert installs(computer) == []
    assert all("--dry" in call for call in computer.calls("uv"))
    assert not (computer.root / "work").exists()
    assert not setup.tools_file("demo").exists()


def test_setup_twice(computer: Computer, capsys) -> None:
    computer.run("setup", "--profile", "web", "--yes")
    # The tool that is new enough is left alone.
    assert installs(computer) == [["old@5.9.0"]]
    assert '"old" = "5.9.0"' in setup.tools_file("demo").read_text()
    assert (computer.root / "work" / "app" / ".git").exists()
    assert computer.calls("prek") == [
        ["prek", "-C", str(computer.root / "work" / "app"), "install"]
    ]
    shown = capsys.readouterr().err
    assert "Next: Start it" in shown
    # The shell still finds the old one first, and another install can't help.
    assert "Next: Add `mise activate`" in shown
    (computer.root / "work" / "app" / ".git" / "hooks" / "pre-commit").touch()
    computer.run("setup", "--profile", "web", "--yes")
    assert "nothing to change" in capsys.readouterr().err
    assert installs(computer) == [["old@5.9.0"]]
    found = computer.checks(capsys, "web")
    assert found["old"]["state"] == "ok"
    assert found["PATH"]["state"] == "problem"


def test_hooks_registered_in_git_config_are_found(computer: Computer) -> None:
    computer.run("setup", "--profile", "web", "--yes")
    app = str(computer.root / "work" / "app")
    assert setup._hook_missing(Path(app))
    # Someone's own hook for every repo doesn't count.
    for scope, key, value in (
        ("--global", "hook.scan.event", "pre-commit"),
        ("--local", "prek.managedHook", "pre-commit"),
    ):
        assert setup._hook_missing(Path(app))
        subprocess.run(["git", "-C", app, "config", scope, key, value], check=True)
    assert not setup._hook_missing(Path(app))


def test_a_second_profile_keeps_the_first_ones_tools(computer: Computer) -> None:
    computer.run("setup", "--profile", "web", "--yes")
    computer.run("setup", "--profile", "ops", "--yes")
    assert installs(computer)[1] == ["gone-cli@1.2.3"]
    text = setup.tools_file("demo").read_text()
    assert '"old" = "5.9.0"' in text
    assert '"gone-cli" = "1.2.3"' in text


def test_setup_follows_a_new_pin(computer: Computer) -> None:
    computer.run("setup", "--profile", "web", "--yes")
    registry = computer.root / "registry.toml"
    registry.write_text(registry.read_text().replace('"5.9.0"', '"5.9.1"'))
    computer.run("setup", "--profile", "web", "--yes")
    assert installs(computer)[1] == ["old@5.9.1"]


def wanted(computer: Computer, profile: str, here: Platform, monkeypatch) -> dict:
    """Return what pyinfra would be asked for, or nothing."""
    seen: list[dict] = []
    original = setup._pyinfra

    def record(asked: dict, *flags: str) -> object:
        seen.append(dict(asked))
        return original(asked, *flags)

    monkeypatch.setattr(setup, "_pyinfra", record)
    monkeypatch.setenv("PLAN", CHANGE)
    registry = load_registry(computer.root / "registry.toml")
    advice: list[str] = []
    setup.system_steps(registry, registry.profiles[profile], here, advice)
    return {**(seen[0] if seen else {}), "advice": advice}


def test_setup_leaves_system_packages_alone(computer: Computer, monkeypatch) -> None:
    here = Platform(("debian",))
    assert wanted(computer, "web", here, monkeypatch) == {"advice": []}
    # Adding mise's repository twice breaks apt.
    (computer.bin / "sys").unlink()
    asked = wanted(computer, "web", here, monkeypatch)
    assert asked["packages"] == ["sys-tools"]
    assert not asked["extrepo_mise"]


@pytest.mark.parametrize(
    ("name", "packages"),
    [("debian", ["ca-certificates", "extrepo"]), ("arch", ["mise"])],
)
def test_setup_installs_mise_where_it_is_missing(
    computer: Computer, monkeypatch, name: str, packages: list[str]
) -> None:
    (computer.bin / "mise").unlink()
    asked = wanted(computer, "web", Platform((name,)), monkeypatch)
    assert asked["packages"] == packages
    assert asked["extrepo_mise"] == (name == "debian")


def test_setup_installs_docker_only_where_it_can(
    computer: Computer, monkeypatch
) -> None:
    (computer.bin / "docker").unlink()
    # The real one may already have this person in it.
    monkeypatch.setattr(setup.grp, "getgrnam", {}.__getitem__)
    asked = wanted(computer, "web", Platform(("debian",)), monkeypatch)
    assert asked["packages"] == ["docker.io"]
    assert asked["docker_user"]
    for here, advice in (
        (Platform(("debian",), wsl=True), "Docker Desktop on Windows"),
        (Platform(("debian-12", "debian")), "Docker Engine"),
        (Platform(("macos",)), "OrbStack"),
    ):
        computer.says("brew", "")
        asked = wanted(computer, "web", here, monkeypatch)
        assert "packages" not in asked
        assert advice in asked["advice"][0]


REFUSED = "permission denied while trying to connect to unix:///var/run/docker.sock"


@pytest.mark.parametrize(
    ("failure", "changes"),
    [
        (REFUSED, True),
        (REFUSED, False),
        ("Cannot connect to the daemon at unix:///var/run/docker.sock", False),
        ("ssh: Permission denied (publickey)", False),
    ],
)
def test_setup_gives_access_only_where_docker_refuses(
    computer: Computer, monkeypatch, failure: str, *, changes: bool
) -> None:
    computer.add("docker", f"#!/bin/sh\necho '{failure}' >&2\nexit 1\n")
    monkeypatch.setattr(setup, "SYSTEMD", computer.root)
    # Without a docker group, `usermod` would fail.
    group = type("Group", (), {"gr_mem": []})
    groups = {"docker": group} if changes or failure != REFUSED else {}
    monkeypatch.setattr(setup.grp, "getgrnam", groups.__getitem__)
    asked = wanted(computer, "web", Platform(("debian",)), monkeypatch)
    assert bool(asked.get("docker_user")) == changes
    assert not asked.get("docker_service")
    assert asked["advice"]


def test_a_probe_cannot_install_anything(computer: Computer, capsys) -> None:
    computer.add("fine", '#!/bin/sh\n[ "$MISE_AUTO_INSTALL" = false ] && echo 10.0\n')
    assert computer.checks(capsys, "web")["fine"]["detail"] == "10.0"


@pytest.mark.parametrize(
    ("source", "installed"),
    [("config.toml", False), ("conf.d/demo.toml", True), (None, True)],
)
def test_a_persons_own_mise_version_wins(
    computer: Computer, capsys, monkeypatch, source: str | None, *, installed: bool
) -> None:
    rows = [{"version": "5.1.0", "source": {"path": f"/me/{source}"}}] if source else []
    monkeypatch.setenv("MISE_ROWS", json.dumps(rows))
    computer.run("setup", "--profile", "web", "--yes")
    assert installs(computer) == ([["old@5.9.0"]] if installed else [])
    advice = "/me/config.toml chooses 5.1.0. Run `mise use --global old@5.9.0`"
    assert (advice in capsys.readouterr().err) != installed
    if not installed:
        assert computer.checks(capsys, "web")["old"]["fix"] == advice


@pytest.mark.parametrize("scope", ["--global", "--local"])
@pytest.mark.parametrize(("version", "refused"), [("2.53.1", True), ("2.54.0", False)])
def test_hooks_with_a_persons_own_hooks_folder(
    computer: Computer, capsys, version: str, scope: str, *, refused: bool
) -> None:
    git = os.path.realpath(str(shutil.which("git")))
    mine, app = computer.root / "mine", computer.root / "work" / "app"
    mine.mkdir()
    (mine / "pre-commit").touch()
    if scope == "--local":
        subprocess.run([git, "clone", "-q", computer.root / "origin", app], check=True)
        shutil.rmtree(app / ".git" / "hooks", ignore_errors=True)
    where = [git, "-C", app if app.exists() else computer.root]
    subprocess.run([*where, "config", scope, "core.hooksPath", mine], check=True)
    (computer.bin / "git").unlink()
    computer.add(
        "git",
        f'#!/bin/sh\n[ "$1" = version ] && echo git version {version} && exit\n'
        f'exec {git} "$@"\n',
    )
    computer.run("setup", "--profile", "web", "--yes")
    assert (computer.calls("prek") == []) == refused
    shown = capsys.readouterr()
    assert ("core.hooksPath is set" in shown.err) == refused
    assert (
        "commit hooks in" in shown.out or "its commit hooks" in shown.out
    ) != refused


@pytest.mark.parametrize("interactive", [True, False])
# With a saved login, the check fails. Without one, the login does.
@pytest.mark.parametrize("fails", ["expiry", "get"])
def test_setup_works_while_a_login_service_is_down(
    computer: Computer, capsys, monkeypatch, interactive: bool, fails: str
) -> None:
    def missing(*_: object) -> None:
        msg = "no login"
        raise NotLoggedInError(msg)

    def down(*_: object) -> None:
        msg = "can't reach it"
        raise GerefaError(msg)

    monkeypatch.setattr(EnvironmentProvider, "expiry", missing)
    monkeypatch.setattr(EnvironmentProvider, fails, down)
    computer.run("setup", "--profile=ops", "--yes", interactive=interactive)
    assert installs(computer)
    told = "Next: Log in to db later: can't reach it" in capsys.readouterr().err
    assert told == interactive


def test_a_failed_install_is_not_pinned(computer: Computer) -> None:
    computer.add("mise", '#!/bin/sh\n[ "$1" = ls ] && echo "[]"\n')
    with pytest.raises(GerefaError, match="mise install"):
        computer.run("setup", "--profile=ops", "--yes")
    assert not setup.tools_file("demo").exists()


def test_a_missing_compose_plugin_is_reported(computer: Computer, capsys) -> None:
    docker = DOCKER.format(version="29", info='{"MemTotal": 16000000000}')
    computer.add("docker", docker.replace("echo 5.0.0", "exit 1"))
    assert computer.checks(capsys, "web")["docker compose"]["state"] == "problem"
    computer.run("setup", "--profile=web", "--yes")
    assert "Next: Install Docker's Compose plugin" in capsys.readouterr().err


def test_setup_refuses_sudo(computer: Computer, monkeypatch) -> None:
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setenv("SUDO_USER", "me")
    with pytest.raises(GerefaError, match="without sudo"):
        computer.run("setup", "--profile", "web", "--yes")


def test_setup_reports_a_failed_system_check(computer: Computer, monkeypatch) -> None:
    monkeypatch.setenv("PLAN", "not json")
    (computer.bin / "sys").unlink()
    with pytest.raises(GerefaError, match="can't check the system packages"):
        computer.run("setup", "--profile", "web", "--yes")


def test_setup_does_not_clone_over_other_files(computer: Computer) -> None:
    (computer.root / "work" / "app").mkdir(parents=True)
    (computer.root / "work" / "app" / "notes").touch()
    with pytest.raises(GerefaError, match="is in the way"):
        computer.run("setup", "--profile", "web", "--yes")


def test_setup_stops_when_a_step_fails(computer: Computer) -> None:
    computer.add("mise", "#!/bin/sh\nexit 3\n")
    with pytest.raises(GerefaError, match="failed with exit code 3"):
        computer.run("setup", "--profile", "web", "--yes")
    assert not (computer.root / "work" / "app").exists()


def test_profiles_must_name_known_things(computer: Computer) -> None:
    path = computer.root / "registry.toml"
    path.write_text(path.read_text().replace('["old", "fine", "sys"]', '["nope"]'))
    with pytest.raises(GerefaError, match="unknown tools"):
        load_registry(path)
