"""Cluster access, against a fake Vault and fake `aws` and `kubectl` programs."""

import json
import os
import shutil
import stat
import sys
import threading
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
from run_command import run_command

from gerefa import cache, clusters, vault, vault_aws
from gerefa.credentials import CredentialRequest
from gerefa.errors import GerefaError, NotLoggedInError, UsageError
from gerefa.registry import load_registry

OLD = "/home/me/repo/scripts/old.py"

# Records each call, and answers as the real program does.
AWS = f"""#!{sys.executable}
import json, os, sys
words = sys.argv[1:]
keys = {{k: v for k, v in os.environ.items() if k.startswith("AWS_")}}
with open(os.environ["CALLS"], "a") as log:
    log.write(json.dumps({{"argv": words, "keys": keys}}) + "\\n")
if os.environ.get("AWS_FAILS"):
    sys.exit("AccessDenied: no")
name = words[3]
answer = {{
    "list-clusters": {{"clusters": ["two", "one"]}},
    "describe-cluster": {{"cluster": {{
        "endpoint": f"https://{{name}}.example.com",
        "certificateAuthority": {{"data": "Q0E="}},
    }}}},
    "list-access-entries": {{"accessEntries": [
        "arn:aws:iam::1:user/someone",
        f"arn:aws:iam::1:role/{{name}}-admin-role-123",
    ]}},
    "get-token": {{"kind": "ExecCredential", "status": {{"token": "k8s-aws-v1.x"}}}},
}}
print(json.dumps(answer[words[1]]))
"""
KUBECTL = f"""#!{sys.executable}
import sys
print(open(sys.argv[sys.argv.index("--kubeconfig") + 1]).read())
"""


class FakeVault:
    """Vault's token lookup and AWS secrets engine."""

    def __init__(self) -> None:
        self.valid = {"good"}
        self.lease = 8 * 60 * 60
        self.issued: list[str] = []
        self.lookups = 0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                accepted = self.headers["X-Vault-Token"] in fake.valid
                fake.lookups += self.path.endswith("lookup-self")
                if not accepted or self.path.endswith("forbidden-role"):
                    status, data = 403, {"errors": ["permission denied"]}
                elif self.path.endswith("lookup-self"):
                    status, data = (
                        200,
                        {"data": {"expire_time": "2030-01-02T03:04:05Z"}},
                    )
                else:
                    fake.issued.append(self.path)
                    keys = {
                        "access_key": f"AK{len(fake.issued)}",
                        "secret_key": "SECRET",
                        "security_token": "SESSION",
                    }
                    status, data = 200, {"data": keys, "lease_duration": fake.lease}
                self.send_response(status)
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())

            def log_message(self, format: str, *args: object) -> None: ...

        self.server = ThreadingHTTPServer(("localhost", 0), Handler)
        self.address = f"http://localhost:{self.server.server_port}"

    def log_in(self, role: str, token: str = "good") -> Path:
        path = vault.cache_path(self.address, role)
        path.parent.mkdir(exist_ok=True)
        path.write_text(json.dumps({"token": token}))
        return path


@pytest.fixture
def fake(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeVault]:
    monkeypatch.setenv("VAULT_TOKEN_CACHE_DIR", str(workspace / "vault"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(workspace / "cache"))
    monkeypatch.setenv("HOME", str(workspace))
    monkeypatch.setenv("CALLS", str(workspace / "calls"))
    monkeypatch.setenv("AWS_PROFILE", "missing")
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("KUBERNETES_EXEC_INFO", raising=False)
    programs = workspace / "bin"
    programs.mkdir()
    for name, text in {"aws": AWS, "kubectl": KUBECTL, "demo": "#!/bin/sh"}.items():
        (programs / name).write_text(text)
        (programs / name).chmod(0o755)
    monkeypatch.setenv("PATH", f"{programs}:{os.environ['PATH']}")
    monkeypatch.setattr(sys, "argv", ["demo"])
    fake = FakeVault()
    (workspace / "registry.toml").write_text(
        f"""
workspace_root = "{workspace}"
repos = {{}}
groups = {{}}
environments = {{ production = "Production" }}
[services.vault.environments]
production = {{ url = "{fake.address}" }}
[credentials.aws]
provider = "vault-aws"
environment = "production"
roles = ["readonly", "developer"]
default_role = "developer"
settings = {{ mount = "aws-main", aws_role = "shared-{{role}}" }}
[clusters]
credential = "aws"
region = "us-east-9"
kubeconfig = "~/.kube/demo.yaml"
readonly_role = "readonly"
admin_role_prefix = "{{cluster}}-admin"
replaces = "scripts/old.py"
"""
    )
    threading.Thread(
        target=fake.server.serve_forever, args=(0.02,), daemon=True
    ).start()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


@pytest.fixture
def run(fake, workspace: Path):
    def call(*tokens: str, interactive: bool = False) -> object:
        registry = load_registry(workspace / "registry.toml")
        return run_command(registry, *tokens, interactive=interactive)

    return call


def calls(workspace: Path) -> list[dict]:
    path = workspace / "calls"
    return [json.loads(line) for line in path.read_text().splitlines()]


def written(workspace: Path) -> dict:
    return json.loads((workspace / ".kube" / "demo.yaml").read_text())


def request(address: str, aws_role: str = "shared-{role}") -> CredentialRequest:
    return CredentialRequest(
        name="aws",
        environment="production",
        role="developer",
        interactive=False,
        settings={"mount": "aws-main", "aws_role": aws_role},
        services={"vault": {"url": address}},
    )


def test_aws_credentials_are_cached_privately(fake, workspace: Path) -> None:
    fake.log_in("developer")
    provider = vault_aws.VaultAwsProvider()
    first = provider.get(request(fake.address))
    assert first.variables == {
        "AWS_ACCESS_KEY_ID": "AK1",
        "AWS_SECRET_ACCESS_KEY": "SECRET",
        "AWS_SESSION_TOKEN": "SESSION",
        "AWS_SECURITY_TOKEN": "SESSION",
    }
    assert "SECRET" not in repr(first)
    assert first.expires_at
    left = first.expires_at - datetime.now(UTC)
    assert timedelta(hours=7, minutes=59) < left <= timedelta(hours=8)
    # Still there without a Vault login, until they expire.
    fake.valid.clear()
    assert provider.get(request(fake.address)) == first
    assert fake.issued == ["/v1/aws-main/creds/shared-developer"]
    (saved,) = (workspace / "cache" / "gerefa" / "aws").glob("*.json")
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600


def test_a_pipeline_leaves_no_aws_credentials_on_disk(
    fake, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.log_in("developer")
    monkeypatch.setenv("VAULT_AWS_AUTH_ROLE", "worker")
    monkeypatch.setattr(
        vault, "_aws_login", lambda _address, _role: vault.VaultToken("good", None)
    )
    asked = request(fake.address)
    assert vault_aws.VaultAwsProvider().get(asked).variables["AWS_ACCESS_KEY_ID"]
    assert not vault_aws._path(fake.address, asked).exists()


def test_credentials_about_to_expire_are_replaced(fake) -> None:
    fake.log_in("developer")
    fake.lease = 4 * 60
    provider = vault_aws.VaultAwsProvider()
    provider.get(request(fake.address))
    provider.get(request(fake.address))
    assert len(fake.issued) == 2


def test_a_refused_aws_role_says_why(fake) -> None:
    fake.log_in("developer")
    with pytest.raises(GerefaError, match="forbidden-role: permission denied"):
        vault_aws.VaultAwsProvider().get(request(fake.address, "forbidden-role"))


@pytest.mark.parametrize("missing", ["mount", "aws_role"])
def test_a_missing_setting_is_named(fake, missing: str) -> None:
    fake.log_in("developer")
    asked = request(fake.address)
    del asked.settings[missing]
    with pytest.raises(GerefaError, match=f"has no `{missing}` in its settings"):
        vault_aws.VaultAwsProvider().get(asked)


def test_status_issues_no_credentials(fake, run, capsys) -> None:
    fake.log_in("developer")
    assert run("status", "--json") == 0
    rows = json.loads(capsys.readouterr().out)["credentials"]
    assert [(r["role"], r["state"]) for r in rows] == [
        ("readonly", "not_logged_in"),
        ("developer", "valid"),
    ]
    assert rows[1]["expires_at"].startswith("2030-01-02")
    assert fake.issued == []


def test_a_rejected_token_is_asked_about_once(fake) -> None:
    path = fake.log_in("developer", "expired")
    for _ in range(3):
        assert vault.cached_token(fake.address, "developer") is None
    assert fake.lookups == 1
    assert not path.exists()


def test_a_newer_token_is_not_deleted(fake) -> None:
    path = fake.log_in("developer", "new")
    vault._forget(path, "old")
    assert path.exists()


def test_kubeconfig_covers_every_cluster(fake, run, workspace: Path, capsys) -> None:
    fake.log_in("developer")
    run("cluster", "kubeconfig", "--with-readonly")
    config = written(workspace)
    assert [c["name"] for c in config["contexts"]] == [
        "one",
        "two",
        "one-readonly",
        "two-readonly",
    ]
    assert capsys.readouterr().out.split() == [c["name"] for c in config["contexts"]]
    assert "current-context" not in config
    assert config["clusters"][0] == {
        "name": "one",
        "cluster": {
            "server": "https://one.example.com",
            "certificate-authority-data": "Q0E=",
        },
    }
    users = {u["name"]: u["user"]["exec"] for u in config["users"]}
    assert {c["context"]["user"] for c in config["contexts"]} == set(users)
    assert users["one-developer"]["command"] == str(workspace / "bin" / "demo")
    assert users["one-readonly"]["args"] == [
        "cluster",
        "token",
        "one",
        "--role",
        "readonly",
    ]
    mode = (workspace / ".kube" / "demo.yaml").stat().st_mode
    assert stat.S_IMODE(mode) == 0o600
    for call in calls(workspace):
        assert call["argv"][-4:] == ["--region", "us-east-9", "--output", "json"]
        # The person's own profile must not compete with Vault's credentials.
        assert "AWS_PROFILE" not in call["keys"]
        assert call["keys"]["AWS_ACCESS_KEY_ID"] == "AK1"


def test_admin_access_uses_the_persons_own_identity(
    fake, run, workspace: Path, capsys
) -> None:
    fake.log_in("readonly")
    run("cluster", "kubeconfig", "--role", "admin", "--current-context", "two")
    assert fake.issued == ["/v1/aws-main/creds/shared-readonly"]
    config = written(workspace)
    assert config["current-context"] == "two"
    arguments = config["users"][0]["user"]["exec"]["args"]
    role = "arn:aws:iam::1:role/one-admin-role-123"
    assert arguments[2:] == ["one", "--role", "admin", "--admin-role", role]
    capsys.readouterr()
    run(*arguments)
    assert json.loads(capsys.readouterr().out)["kind"] == "ExecCredential"
    last = calls(workspace)[-1]
    assert last["argv"][-2:] == ["--role-arn", role]
    assert last["keys"]["AWS_PROFILE"] == "missing"
    assert "AK1" not in last["keys"].values()


def test_token_prints_only_the_credential(fake, run, workspace: Path, capsys) -> None:
    fake.log_in("developer")
    run("cluster", "token", "one", "--role", "developer")
    assert json.loads(capsys.readouterr().out)["status"]["token"] == "k8s-aws-v1.x"
    assert calls(workspace)[-1]["keys"]["AWS_SESSION_TOKEN"] == "SESSION"


@pytest.mark.parametrize(
    ("info", "ci", "opens"),
    [
        ('{"spec": {"interactive": true}}', "", True),
        ('{"spec": {"interactive": true}}', "1", False),
        ('{"spec": {"interactive": false}}', "", False),
        ('{"spec": null}', "", False),
        ("{", "", False),
    ],
)
def test_kubectl_decides_whether_a_browser_may_open(
    fake, run, monkeypatch: pytest.MonkeyPatch, info: str, ci: str, opens: bool
) -> None:
    monkeypatch.setenv("KUBERNETES_EXEC_INFO", info)
    monkeypatch.setenv("CI", ci)
    opened = []

    def log_in(address: str, role: str) -> vault.VaultToken:
        opened.append(role)
        return vault.VaultToken("good", None)

    monkeypatch.setattr(vault, "log_in", log_in)
    if opens:
        run("cluster", "token", "one")
    else:
        with pytest.raises(NotLoggedInError) as caught:
            run("cluster", "token", "one", interactive=True)
        hint = "login aws --env production --role developer"
        assert caught.value.login == hint
    assert opened == (["developer"] if opens else [])


def user(name: str, *arguments: str) -> dict:
    return {"name": name, "user": {"exec": {"command": "python", "args": arguments}}}


def context(name: str, cluster: str, user: str) -> dict:
    return {"name": name, "context": {"cluster": cluster, "user": user}}


def test_it_replaces_only_its_own_kubeconfig(fake, run, workspace: Path) -> None:
    fake.log_in("developer")
    path = workspace / ".kube" / "demo.yaml"
    path.parent.mkdir()
    old = {"kind": "Config", "users": [user("a", OLD, "exec-credential")]}
    path.write_text(json.dumps(old))
    run("cluster", "kubeconfig")
    run("cluster", "kubeconfig")
    config = written(workspace)
    assert "a" not in [u["name"] for u in config["users"]]
    config["users"].append(user("mine", "something"))
    path.write_text(json.dumps(config))
    before = path.read_text()
    with pytest.raises(GerefaError, match=r"didn't write \(mine\)"):
        run("cluster", "kubeconfig")
    assert path.read_text() == before


@pytest.mark.parametrize(
    "text",
    [
        "replicaCount: 1\n",
        "app:\n  kind: Config\n",
        '{"kind": "Config", "contexts": [{"name": "a", "context": {"user": "b"}}]}',
        '{"kind": "Config", "clusters": [{"name": "a"}]}',
    ],
)
def test_it_never_replaces_another_file(fake, run, workspace: Path, text: str) -> None:
    fake.log_in("developer")
    path = workspace / "values.yaml"
    path.write_text(text)
    with pytest.raises(GerefaError, match="Choose another file"):
        run("cluster", "kubeconfig", "--output", str(path))
    assert path.read_text() == text


def test_a_folder_is_not_a_kubeconfig(fake, run, workspace: Path) -> None:
    with pytest.raises(GerefaError, match="isn't a kubeconfig"):
        run("cluster", "kubeconfig", "--output", str(workspace))


@pytest.mark.parametrize(
    "kind", ["kind: Config", 'kind: "Config"', '{"kind":"Config"}']
)
def test_kubeconfigs_are_recognized(kind: str) -> None:
    assert clusters._says_kubeconfig(f"{kind}\n")


def test_nobody_to_log_in_fails_without_waiting(
    fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(cache, "LOCK_TIMEOUT_SECONDS", 0)
    path = vault_aws._path(fake.address, request(fake.address))
    with cache.lock(path.with_suffix(".lock")), pytest.raises(NotLoggedInError):
        vault_aws.VaultAwsProvider().get(request(fake.address))


@pytest.mark.parametrize("may_prompt", [True, False])
def test_a_program_gets_a_terminal_only_if_it_may_prompt(may_prompt: bool) -> None:
    code = "import os; print(os.getsid(0) == os.getpid())"
    alone = clusters._run([sys.executable, "-c", code], may_prompt=may_prompt)
    assert alone.strip() == str(not may_prompt)


def test_a_program_that_hangs_is_stopped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(clusters, "RUN_TIMEOUT_SECONDS", 0.2)
    with pytest.raises(GerefaError, match="took more than"):
        clusters._run([sys.executable, "-c", "import time; time.sleep(9)"])


def test_old_entries_are_removed_only_when_asked(
    fake, run, workspace: Path, capsys
) -> None:
    fake.log_in("developer")
    default = workspace / ".kube" / "config"
    default.parent.mkdir()
    text = json.dumps(
        {
            "users": [user("old", OLD, "exec-credential"), user("mine", "x")],
            "contexts": [
                context("old", "gone", "old"),
                context("old-shared", "shared", "old"),
                context("mine", "shared", "mine"),
            ],
            "clusters": [{"name": "gone"}, {"name": "shared"}],
            "current-context": "old",
        }
    )
    default.write_text(text)
    default.chmod(0o600)
    run("cluster", "kubeconfig")
    assert default.read_text() == text
    assert "--remove-old" in capsys.readouterr().err
    run("cluster", "kubeconfig", "--remove-old")
    assert "removed old, old-shared from" in capsys.readouterr().err
    left = json.loads(default.read_text())
    assert [u["name"] for u in left["users"]] == ["mine"]
    assert [c["name"] for c in left["contexts"]] == ["mine"]
    assert left["clusters"] == [{"name": "shared"}]
    assert not left["current-context"]
    (backup,) = default.parent.glob("config.bak-*")
    assert backup.read_text() == text
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600


def test_a_backup_is_private_before_it_has_content(
    workspace: Path, monkeypatch: pytest.MonkeyPatch, fake
) -> None:
    config = workspace / "config"
    config.write_text(json.dumps({"users": [user("old", OLD)]}))
    config.chmod(0o644)
    modes = []
    copy = shutil.copyfile

    def copyfile(source: Path, target: Path) -> None:
        modes.append(stat.S_IMODE(target.stat().st_mode))
        copy(source, target)

    monkeypatch.setattr(shutil, "copyfile", copyfile)
    spec = load_registry(workspace / "registry.toml").clusters
    _, backup = clusters.remove_replaced(config, spec)
    assert modes == [0o600]
    assert stat.S_IMODE(backup.stat().st_mode) == 0o600


def test_old_entries_are_not_replaced_before_their_backup(
    fake, run, workspace: Path
) -> None:
    fake.log_in("developer")
    default = workspace / ".kube" / "config"
    default.parent.mkdir(exist_ok=True)
    text = json.dumps({"kind": "Config", "users": [user("old", OLD)]})
    default.write_text(text)
    link = workspace / "link"
    link.symlink_to(default)
    # Stands in for another spelling on a filesystem that ignores case.
    other_name = workspace / "other-name"
    other_name.hardlink_to(default)
    for output in (default, link, other_name):
        with pytest.raises(UsageError, match="--output has to be another file"):
            run("cluster", "kubeconfig", "--remove-old", "--output", str(output))
    assert default.read_text() == text


def test_entries_added_during_the_login_are_kept(
    fake, run, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.log_in("developer")
    path = workspace / "new.yaml"
    text = json.dumps({"kind": "Config", "users": [user("mine", "other")]})
    find = clusters.find_clusters

    def find_clusters(*args, **kwargs):
        path.write_text(text)
        return find(*args, **kwargs)

    monkeypatch.setattr(clusters, "find_clusters", find_clusters)
    with pytest.raises(UsageError, match="didn't write"):
        run("cluster", "kubeconfig", "--output", str(path))
    assert path.read_text() == text


@pytest.mark.parametrize(
    ("tokens", "message"),
    [
        (["kubeconfig", "--role", "root"], "--role can't be 'root'"),
        (["kubeconfig", "--current-context", "three"], "no context 'three'"),
        (["token", "one", "--role", "admin"], "--admin-role is required"),
        (["token", "one", "--role", "readonly"], "not logged in"),
    ],
)
def test_cluster_refuses(fake, run, tokens: list[str], message: str) -> None:
    fake.log_in("developer")
    with pytest.raises(GerefaError, match=message):
        run("cluster", *tokens)


def test_an_aws_failure_is_shown(
    fake, run, workspace: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    fake.log_in("developer")
    monkeypatch.setenv("AWS_FAILS", "1")
    with pytest.raises(GerefaError, match="list-clusters` failed: AccessDenied: no"):
        run("cluster", "kubeconfig")
    assert not (workspace / ".kube" / "demo.yaml").exists()


@pytest.mark.parametrize(
    ("old", "new", "message"),
    [
        ('credential = "aws"', 'credential = "nope"', "fixed environment"),
        ('environment = "production"', 'environment = "target"', "fixed environment"),
        ('readonly_role = "readonly"', 'readonly_role = "x"', "readonly_role 'x'"),
        ("groups = {}", 'groups = { cluster = { help = "" } }', "belong to gerefa"),
    ],
)
def test_a_wrong_registry_is_refused(
    fake, workspace: Path, old: str, new: str, message: str
) -> None:
    path = workspace / "registry.toml"
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new))
    with pytest.raises(GerefaError, match=message):
        load_registry(path)
