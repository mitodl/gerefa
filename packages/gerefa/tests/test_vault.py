"""Vault login against a fake Vault and a fake browser, over real sockets."""

import base64
import json
import os
import socket
import stat
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from functools import partial
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.metadata import EntryPoint
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen

import pytest
from run_command import run_command

from gerefa import browser as browser_login
from gerefa import cache, credentials, vault
from gerefa.credentials import CredentialRequest
from gerefa.errors import GerefaError, NotLoggedInError, UnavailableError
from gerefa.registry import Registry, load_registry

EXPIRES = "2030-01-02T03:04:05.123456789Z"


class FakeVault:
    """Vault's OIDC endpoints. It records the logins that reach it."""

    def __init__(self) -> None:
        self.valid: set[str] = set()
        self.logins: list[dict[str, str]] = []
        self.requested: list[dict[str, str]] = []
        self.status: int | None = None
        # Sent as they are in place of the lookup reply.
        self.raw: bytes | None = None
        self.location: str | None = None
        self.seen_tokens: list[str | None] = []
        self.suffix = ""
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def reply(self, status: int, data: object) -> None:
                self.send_response(status)
                self.end_headers()
                self.wfile.write(json.dumps(data).encode())

            def do_POST(self) -> None:
                size = int(self.headers["Content-Length"])
                body = json.loads(self.rfile.read(size))
                fake.requested.append(body)
                if self.path == "/v1/auth/aws/login":
                    if body["role"] == "wrong-account":
                        self.reply(400, {"errors": ["not a trusted principal"]})
                        return
                    fake.valid.add("aws-token")
                    self.reply(200, {"auth": {"client_token": "aws-token"}})
                    return
                if body["role"] == "unknown":
                    self.reply(200, {"data": {"auth_url": ""}})
                    return
                query = urlencode({"state": "right", "nonce": "n"})
                url = f"https://idp.example.com/auth?{query}"
                self.reply(200, {"data": {"auth_url": url}})

            def do_GET(self) -> None:
                parts = urlsplit(self.path)
                fake.seen_tokens.append(self.headers["X-Vault-Token"])
                if fake.location:
                    self.send_response(307)
                    self.send_header("Location", fake.location)
                    self.end_headers()
                elif fake.raw is not None:
                    self.send_response(fake.status or 200)
                    self.send_header("Content-Length", str(len(fake.raw) or 9))
                    self.end_headers()
                    self.wfile.write(fake.raw)
                elif fake.status:
                    self.reply(fake.status, {"errors": ["sealed"]})
                elif parts.path.endswith("lookup-self"):
                    if self.headers["X-Vault-Token"] in fake.valid:
                        self.reply(200, {"data": {"expire_time": EXPIRES}})
                    else:
                        self.reply(403, {"errors": ["permission denied"]})
                else:
                    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
                    if query["code"] == "denied":
                        self.reply(400, {"errors": ["no such claim"]})
                        return
                    fake.logins.append(query)
                    token = f"token-{len(fake.logins)}"
                    fake.valid.add(token)
                    self.reply(200, {"auth": {"client_token": token + fake.suffix}})

            def log_message(self, format: str, *args: object) -> None: ...

        self.server = ThreadingHTTPServer(("localhost", 0), Handler)
        self.address = f"http://localhost:{self.server.server_port}"


@pytest.fixture
def fake(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[FakeVault]:
    monkeypatch.setenv("VAULT_TOKEN_CACHE_DIR", str(tmp_path / "cache"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    with socket.socket() as probe:
        probe.bind(("localhost", 0))
        monkeypatch.setattr(vault, "CALLBACK_PORT", probe.getsockname()[1])
    fake = FakeVault()
    threading.Thread(
        target=fake.server.serve_forever, args=(0.02,), daemon=True
    ).start()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


def visit(**query: str) -> int:
    """Open the callback address, as the browser does."""
    url = f"http://localhost:{vault.CALLBACK_PORT}/oidc/callback?{urlencode(query)}"
    try:
        with urlopen(url, timeout=5) as response:
            return int(response.status)
    except HTTPError as error:
        return error.code


@pytest.fixture
def browser(monkeypatch: pytest.MonkeyPatch) -> Callable[..., list[int]]:
    """Send these redirects, in order, when the login opens a browser."""

    def use(*redirects: dict[str, str]) -> list[int]:
        seen: list[int] = []

        def browse() -> None:
            seen.extend(visit(**query) for query in redirects)

        monkeypatch.setattr(
            browser_login,
            "_open_browser",
            lambda _url: threading.Thread(target=browse, daemon=True).start(),
        )
        return seen

    return use


def request(address: str, *, interactive: bool) -> CredentialRequest:
    return CredentialRequest(
        name="vault",
        environment="qa",
        role="developer",
        interactive=interactive,
        services={"vault": {"url": address}},
    )


def test_login_caches_a_private_token(fake, browser) -> None:
    browser({"state": "right", "code": "c"})
    provider = vault.VaultProvider()
    first = provider.get(request(fake.address, interactive=True))
    assert first.variables == {"VAULT_ADDR": fake.address, "VAULT_TOKEN": "token-1"}
    assert first.expires_at and first.expires_at.year == 2030
    assert "token-1" not in repr(first)
    path = vault.cache_path(fake.address, "developer")
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert json.loads(path.read_text()) == {"token": "token-1"}
    # The second command needs neither a browser nor a person.
    again = provider.get(request(fake.address, interactive=False))
    assert again.variables == first.variables
    assert len(fake.logins) == 1


def test_only_an_explicit_login_changes_the_vault_commands_token(
    fake, browser, home: Path, capsys
) -> None:
    saved = home / ".vault-token"
    saved.write_text("from `vault login`")
    browser({"state": "right", "code": "c"})
    asked = request(fake.address, interactive=True)
    vault.VaultProvider().get(asked)
    assert saved.read_text() == "from `vault login`"
    vault.VaultProvider().get(replace(asked, explicit=True))
    assert saved.read_text() == "token-1"
    assert stat.S_IMODE(saved.stat().st_mode) == 0o600
    assert f"export VAULT_ADDR={fake.address}" in capsys.readouterr().err


@pytest.fixture
def pipeline(monkeypatch: pytest.MonkeyPatch, home: Path) -> None:
    """Set what a pipeline has: AWS credentials and a role, and no browser."""
    monkeypatch.setenv("VAULT_AWS_AUTH_ROLE", "worker")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "hidden")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "session")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


def test_a_pipeline_logs_in_with_aws(fake, pipeline, home: Path) -> None:
    asked = replace(request(fake.address, interactive=False), explicit=True)
    found = vault.VaultProvider().get(asked)
    assert found.variables["VAULT_TOKEN"] == "aws-token"
    (sent,) = fake.requested
    assert sent["role"] == "worker"
    assert sent["iam_http_request_method"] == "POST"
    plain = {
        name: base64.b64decode(sent[f"iam_request_{name}"]).decode()
        for name in ("url", "body", "headers")
    }
    assert plain["url"] == "https://sts.amazonaws.com/"
    assert plain["body"] == "Action=GetCallerIdentity&Version=2011-06-15"
    headers = json.loads(plain["headers"])
    assert headers["X-Amz-Security-Token"] == "session"
    assert "Credential=AKIDEXAMPLE/" in headers["Authorization"]
    assert "/us-east-1/sts/aws4_request" in headers["Authorization"]
    assert "hidden" not in json.dumps(plain)
    # The token stays in memory: workers keep their disks between builds.
    assert not vault.cache_path(fake.address, "developer").exists()
    assert not (home / ".vault-token").exists()


def test_a_pipelines_status_ignores_a_cached_token(fake, pipeline) -> None:
    path = vault.cache_path(fake.address, "developer")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"token": "persons"}))
    fake.valid.add("persons")
    with pytest.raises(NotLoggedInError, match="with AWS as worker"):
        vault.VaultProvider().expiry(request(fake.address, interactive=False))
    assert fake.requested == []


def test_a_refused_aws_login_says_why(fake, pipeline, monkeypatch) -> None:
    monkeypatch.setenv("VAULT_AWS_AUTH_ROLE", "wrong-account")
    with pytest.raises(GerefaError, match="as wrong-account: not a trusted principal"):
        vault.VaultProvider().get(request(fake.address, interactive=False))


def test_a_pipeline_without_aws_credentials(fake, pipeline, monkeypatch) -> None:
    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.delenv(name)
    with pytest.raises(NotLoggedInError, match="no AWS credentials here"):
        vault.VaultProvider().get(request(fake.address, interactive=False))


def test_an_aws_login_without_botocore(fake, pipeline, monkeypatch) -> None:
    monkeypatch.setitem(sys.modules, "botocore.auth", None)
    with pytest.raises(GerefaError, match=r"gerefa\[aws\]"):
        vault.VaultProvider().get(request(fake.address, interactive=False))


def test_vaults_own_redirect_address() -> None:
    assert (vault.CALLBACK_PORT, vault.CALLBACK_PATH) == (8250, "/oidc/callback")


def test_login_binds_the_code_to_this_process(fake, browser) -> None:
    browser({"state": "right", "code": "c"})
    vault.log_in(fake.address, "developer")
    (sent,), (used,) = fake.requested, fake.logins
    port = vault.CALLBACK_PORT
    assert sent["redirect_uri"] == f"http://localhost:{port}/oidc/callback"
    assert used["client_nonce"] == sent["client_nonce"]
    assert len(sent["client_nonce"]) > 30


def test_a_redirect_without_our_state_is_ignored(fake, browser) -> None:
    seen = browser(
        {"code": "attacker"},
        {"state": "wrong", "code": "attacker"},
        {"state": "wrong", "error": "access_denied"},
        {"state": "right", "code": "ours"},
    )
    found = vault.log_in(fake.address, "developer")
    assert found.token == "token-1"
    assert "token-1" not in repr(found)
    assert [login["code"] for login in fake.logins] == ["ours"]
    assert seen[:3] == [400, 400, 400]


def test_a_refused_login_says_why(fake, browser) -> None:
    browser({"state": "right", "error": "access_denied"})
    with pytest.raises(GerefaError, match="access_denied"):
        vault.log_in(fake.address, "developer")
    browser({"state": "right", "code": "denied"})
    with pytest.raises(GerefaError, match="no such claim"):
        vault.log_in(fake.address, "developer")
    with pytest.raises(GerefaError, match="no OIDC role 'unknown'"):
        vault.log_in(fake.address, "unknown")
    assert not vault.cache_path(fake.address, "developer").exists()


def test_login_gives_up(fake, browser, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(browser_login, "LOGIN_TIMEOUT_SECONDS", 0.2)
    browser()
    with pytest.raises(GerefaError, match="nobody finished"):
        vault.log_in(fake.address, "developer")


def test_two_logins_at_once_open_one_browser(fake, browser) -> None:
    browser({"state": "right", "code": "c"})
    with ThreadPoolExecutor(2) as pool:
        found = pool.map(lambda _: vault.log_in(fake.address, "developer"), range(2))
        assert {token.token for token in found} == {"token-1"}
    assert len(fake.logins) == 1


def test_an_expired_token_needs_a_new_login(fake, browser) -> None:
    browser({"state": "right", "code": "c"})
    vault.log_in(fake.address, "developer")
    fake.valid.clear()
    with pytest.raises(NotLoggedInError, match="not logged in") as caught:
        vault.VaultProvider().get(request(fake.address, interactive=False))
    assert caught.value.login == "login vault --env qa --role developer"
    browser({"state": "right", "code": "c"})
    renewed = vault.VaultProvider().get(request(fake.address, interactive=True))
    assert renewed.variables["VAULT_TOKEN"] == "token-2"


def test_an_unreachable_vault_is_not_a_missing_login(fake, browser) -> None:
    browser({"state": "right", "code": "c"})
    vault.log_in(fake.address, "developer")
    fake.status = 503
    with pytest.raises(GerefaError, match="sealed") as caught:
        vault.VaultProvider().get(request(fake.address, interactive=True))
    assert not isinstance(caught.value, NotLoggedInError)


def save(address: str, token: str) -> None:
    path = vault.cache_path(address, "developer")
    path.parent.mkdir(exist_ok=True)
    path.write_text(json.dumps({"token": token}))


def test_a_token_saved_by_hand(fake) -> None:
    fake.valid.add("hvs.SECRET")
    save(fake.address, "hvs.SECRET\n")
    found = vault.cached_token(fake.address, "developer")
    assert found and found.token == "hvs.SECRET"
    save(fake.address, "hvs.SECRET\nX-Other: 1")
    assert vault.cached_token(fake.address, "developer") is None


def test_the_token_does_not_follow_a_redirect(fake) -> None:
    other = FakeVault()
    threading.Thread(
        target=other.server.serve_forever, args=(0.02,), daemon=True
    ).start()
    fake.location = f"{other.address}/v1/auth/token/lookup-self"
    save(fake.address, "hvs.SECRET")
    with pytest.raises(GerefaError, match="HTTP 307"):
        vault.cached_token(fake.address, "developer")
    other.server.shutdown()
    other.server.server_close()
    assert other.seen_tokens == []


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"<html>",
        b"[]",
        b"{}",
        b'{"data": null}',
        b'{"data": {}}',
        b'{"data": {"expire_time": "hvs.SECRET"}}',
    ],
)
def test_a_reply_that_is_not_vaults(fake, raw: bytes) -> None:
    fake.raw = raw
    save(fake.address, "hvs.SECRET")
    with pytest.raises(GerefaError) as caught:
        vault.cached_token(fake.address, "developer")
    assert "hvs.SECRET" not in str(caught.value)


def test_an_error_that_is_cut_short(fake) -> None:
    fake.raw, fake.status = b"", 500
    save(fake.address, "hvs.SECRET")
    with pytest.raises(GerefaError, match="HTTP 500"):
        vault.cached_token(fake.address, "developer")


def test_a_new_token_that_cannot_be_sent(fake, browser) -> None:
    fake.suffix = "\n"
    browser({"state": "right", "code": "c"})
    with pytest.raises(GerefaError) as caught:
        vault.log_in(fake.address, "developer")
    assert "token-1" not in str(caught.value)


def test_a_browser_cannot_touch_the_output(tmp_path: Path) -> None:
    browser = tmp_path / "browser"
    browser.write_text("#!/bin/sh\necho noise\necho noise >&2\nsleep 5\n")
    browser.chmod(0o755)
    code = (
        "from gerefa import browser; browser._open_browser('http://x'); print('token')"
    )
    done = subprocess.run(
        [sys.executable, "-c", code],
        env=os.environ | {"BROWSER": str(browser)},
        capture_output=True,
        text=True,
        # Less than the browser stays open.
        timeout=4,
        check=True,
    )
    assert (done.stdout, done.stderr) == ("token\n", "")


def test_slow_clients_do_not_hold_up_the_login(
    fake, monkeypatch: pytest.MonkeyPatch
) -> None:
    done = threading.Event()

    def browse() -> None:
        address = ("localhost", vault.CALLBACK_PORT)
        silent = [socket.create_connection(address) for _ in range(5)]
        visit(state="right", code="ours")
        done.wait(5)
        for connection in silent:
            connection.close()

    monkeypatch.setattr(
        browser_login,
        "_open_browser",
        lambda _url: threading.Thread(target=browse, daemon=True).start(),
    )
    monkeypatch.setattr(browser_login, "LOGIN_TIMEOUT_SECONDS", 3)
    try:
        assert vault.log_in(fake.address, "developer").token == "token-1"
    finally:
        done.set()


@pytest.mark.parametrize(
    ("family", "host"),
    [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET6, "::1")],
)
def test_login_refuses_when_someone_else_listens(
    fake, browser, family: socket.AddressFamily, host: str
) -> None:
    browser()
    with socket.socket(family) as other:
        try:
            other.bind((host, vault.CALLBACK_PORT))
        except OSError:
            pytest.skip(f"no {host} here")
        other.listen()
        with pytest.raises(GerefaError, match="can't listen on port"):
            vault.log_in(fake.address, "developer")


def test_logins_to_two_vaults_take_turns(fake, browser) -> None:
    browser({"state": "right", "code": "c"})
    with ThreadPoolExecutor() as pool:
        found = list(
            pool.map(partial(vault.log_in, fake.address), ["readonly", "developer"])
        )
    assert {f.token for f in found} == {"token-1", "token-2"}


def test_a_vault_without_an_address(fake) -> None:
    wrong = CredentialRequest(
        "vault", "qa", "developer", interactive=True, services={"vault": {"host": "x"}}
    )
    with pytest.raises(GerefaError, match="vault in qa has no `url`"):
        vault.VaultProvider().get(wrong)


def test_a_login_waits_out_the_one_ahead_and_its_wait(
    fake, browser, monkeypatch: pytest.MonkeyPatch
) -> None:
    browser({"state": "right", "code": "c"})
    monkeypatch.setattr(cache, "LOCK_TIMEOUT_SECONDS", 1)
    path = vault.cache_path(fake.address, "developer").with_suffix(".lock")
    held = threading.Event()

    def hold() -> None:
        with cache.lock(path):
            held.set()
            time.sleep(1.4)

    threading.Thread(target=hold, daemon=True).start()
    assert held.wait(1)
    assert vault.log_in(fake.address, "developer").token == "token-1"


def test_a_login_that_waits_says_so(
    fake, browser, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    monkeypatch.setattr(cache, "LOCK_TIMEOUT_SECONDS", 0.3)
    path = vault.cache_path(fake.address, "developer").with_suffix(".lock")
    with cache.lock(path), pytest.raises(GerefaError, match="another terminal"):
        vault.log_in(fake.address, "developer")
    assert "Waiting for a login" in capsys.readouterr().err


def test_an_environment_without_vault(fake) -> None:
    empty = CredentialRequest("vault", "local", "developer", interactive=True)
    with pytest.raises(UnavailableError):
        vault.VaultProvider().get(empty)


@pytest.mark.parametrize("text", ["", "{", "[]", '{"token": 5}', '{"token": ""}'])
def test_a_broken_cache_file_is_not_a_login(fake, text: str) -> None:
    path = vault.cache_path(fake.address, "developer")
    path.parent.mkdir()
    path.write_text(text)
    assert vault.cached_token(fake.address, "developer") is None


def test_cache_name_matches_the_files_other_tools_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("VAULT_TOKEN_CACHE_DIR", "/cache")
    path = vault.cache_path("https://vault.example.com:8200", "developer")
    assert str(path) == "/cache/https___vault.example.com_8200_developer.json"


@pytest.fixture
def registry(fake, workspace: Path) -> Registry:
    path = workspace / "vault.toml"
    path.write_text(
        f"""
workspace_root = "{workspace}"
repos = {{}}
groups = {{}}
environments = {{ local = "Local", qa = "QA" }}
[services.vault.environments]
qa = {{ url = "{fake.address}" }}
[credentials.vault]
provider = "vault"
roles = ["readonly", "developer"]
default_role = "developer"
"""
    )
    return load_registry(path)


def test_login_then_status(registry, browser, capsys) -> None:
    browser({"state": "right", "code": "c"})
    run_command(registry, "login", "vault", "--env", "qa", interactive=True)
    login = capsys.readouterr()
    assert "vault for qa as developer, until 2030-01-0" in login.err
    assert "token-1" not in login.out + login.err
    assert run_command(registry, "status", "--json") == 0
    shown = capsys.readouterr().out
    assert "token-1" not in shown
    rows = json.loads(shown)["credentials"]
    # Nothing for local, which has no Vault.
    assert [(r["environment"], r["role"], r["state"]) for r in rows] == [
        ("qa", "readonly", "not_logged_in"),
        ("qa", "developer", "valid"),
    ]
    assert rows[1]["expires_at"].startswith("2030-01-02")


def test_a_broken_provider_does_not_hide_the_others(
    registry, workspace: Path, capsys
) -> None:
    path = workspace / "vault.toml"
    broken = """[credentials.broken]
provider = "not-installed"
environment = "qa"
roles = ["only"]
default_role = "only"
"""
    path.write_text(
        path.read_text().replace("[credentials.vault]", broken + "[credentials.vault]")
    )
    assert run_command(load_registry(path), "status") == 1
    shown = capsys.readouterr().out
    assert "broken  qa  only  error: credential provider 'not-installed'" in shown
    assert "vault  qa  developer  not logged in" in shown


@pytest.mark.parametrize("target", ["gerefa.vault:Nope", "gerefa.nope:Nope"])
def test_a_provider_that_cannot_be_loaded(
    monkeypatch: pytest.MonkeyPatch, target: str
) -> None:
    entry = EntryPoint("bad", target, credentials.PROVIDER_GROUP)
    monkeypatch.setattr(credentials, "entry_points", lambda **_: [entry])
    with pytest.raises(GerefaError, match="'bad' can't be loaded"):
        credentials.load_provider("bad")


def test_status_exits_1_when_it_cannot_check(registry, fake, browser, capsys) -> None:
    browser({"state": "right", "code": "c"})
    run_command(registry, "login", "vault", "--env", "qa", interactive=True)
    fake.status = 503
    assert run_command(registry, "status") == 1
    assert "qa  developer  error" in capsys.readouterr().out


def test_the_hint_is_a_command_you_can_run(
    registry, demo, write_repo, workspace: Path
) -> None:
    text = (workspace / "vault.toml").read_text()
    text = text.replace("repos = {}", 'repos = { tools = "https://example.com" }')
    text = text.replace(
        "groups = {}", 'groups = { thing = { help = "Things", repos = ["tools"] } }'
    )
    (workspace / "registry.toml").write_text(text)
    write_repo(
        """[tool.gerefa.commands."thing run"]
run = "task:main"
help = "Run"
effect = "read"
env = { mode = "single", allowed = ["qa"] }
credentials = ["vault"]
"""
    )
    result = demo("thing", "run", "--env", "qa")
    assert result.returncode == 2
    assert "Run `demo login vault --env qa --role developer`" in result.stderr


def test_login_without_a_terminal_says_so(registry, demo, workspace: Path) -> None:
    (workspace / "registry.toml").write_text((workspace / "vault.toml").read_text())
    result = demo("login", "vault", "--env", "qa")
    assert result.returncode == 2
    assert "Run this again in a terminal" in result.stderr
    assert "demo login" not in result.stderr


@pytest.mark.parametrize(
    ("tokens", "message"),
    [
        (["nope"], "unknown credential"),
        (["vault"], "--env is required: local, qa"),
        (["vault", "--env", "prod"], "--env can't be 'prod'"),
        (["vault", "--env", "qa", "--role", "root"], "--role can't be 'root'"),
        (["vault", "--env", "local"], "no vault in local"),
        (["vault", "--env", "qa"], "not logged in"),
    ],
)
def test_login_refuses(registry, tokens: list[str], message: str) -> None:
    with pytest.raises(GerefaError, match=message):
        run_command(registry, "login", *tokens)
