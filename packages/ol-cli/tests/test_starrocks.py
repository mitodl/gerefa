"""StarRocks login against a fake Keycloak and a fake browser, over real sockets."""

import base64
import contextlib
import hashlib
import json
import socket
import stat
import threading
import time
from collections.abc import Iterator
from dataclasses import replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import urlopen

import pytest

from gerefa import browser
from gerefa.credentials import CredentialRequest, load_provider
from gerefa.errors import GerefaError, NotLoggedInError, UnavailableError
from gerefa.tunnel import Target
from ol_cli import starrocks
from ol_cli.starrocks import StarRocksProvider, dev_name


class Keycloak:
    """Keycloak's token endpoint, and a person who finishes each browser login."""

    def __init__(self) -> None:
        self.grants: list[str] = []
        self.challenge = ""
        self.lifetime = 3600
        self.session = 7200
        self.user: str | None = "jdoe-id"
        self.fail_refresh = 0
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:
                body = self.rfile.read(int(self.headers["Content-Length"])).decode()
                form = {k: v[0] for k, v in parse_qs(body).items()}
                fake.grants.append(form["grant_type"])
                status, reply = fake.answer(form)
                self.send_response(status)
                self.end_headers()
                self.wfile.write(json.dumps(reply).encode())

            def log_message(self, format: str, *args: object) -> None: ...

        self.server = ThreadingHTTPServer(("localhost", 0), Handler)
        self.issuer = f"http://localhost:{self.server.server_port}/realms/data"

    def answer(self, form: dict[str, str]) -> tuple[int, dict[str, object]]:
        if form["grant_type"] == "refresh_token":
            if self.fail_refresh:
                return self.fail_refresh, {"error": "invalid_grant"}
        else:
            digest = hashlib.sha256(form["code_verifier"].encode()).digest()
            sent = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
            if form["code"] != "good" or sent != self.challenge:
                return 400, {"error_description": "Code not valid"}
        return 200, {
            "access_token": self.token(),
            "id_token": self.token(),
            "refresh_token": "refresh-me",
            "expires_in": self.lifetime,
            "refresh_expires_in": self.session,
        }

    def token(self) -> str:
        found = {
            "exp": time.time() + self.lifetime,
            "sub": "1234abcd-5678",
            "preferred_username": "jdoe@mit.edu",
            "n": len(self.grants),
        }
        if self.user:
            found["starrocks_username"] = self.user
        body = base64.urlsafe_b64encode(json.dumps(found).encode()).rstrip(b"=")
        return f"head.{body.decode()}.signature"

    def browse(self, url: str) -> None:
        query = {k: v[0] for k, v in parse_qs(urlsplit(url).query).items()}
        assert query["code_challenge_method"] == "S256"
        self.challenge = query["code_challenge"]
        back = urlencode({"state": query["state"], "code": "good"})
        threading.Thread(
            target=lambda: urlopen(f"{query['redirect_uri']}?{back}", timeout=5).read(),
            daemon=True,
        ).start()


@pytest.fixture(autouse=True)
def cache(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path))
    return tmp_path / "starrocks-auth"


@pytest.fixture
def keycloak(cache: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Keycloak]:
    fake = Keycloak()
    monkeypatch.setattr(browser, "_open_browser", fake.browse)
    threading.Thread(
        target=fake.server.serve_forever, args=(0.02,), daemon=True
    ).start()
    yield fake
    fake.server.shutdown()
    fake.server.server_close()


@pytest.fixture
def request_(keycloak: Keycloak) -> CredentialRequest:
    with socket.socket() as probe:
        probe.bind(("localhost", 0))
        port = probe.getsockname()[1]
    return CredentialRequest(
        name="starrocks",
        environment="qa",
        role="yourself",
        interactive=True,
        settings={"client_id": "cli", "callback_port": port},
        services={"starrocks": {"host": "db", "port": 9030, "issuer": keycloak.issuer}},
    )


def test_login_gives_dbt_a_private_token_file(keycloak, request_, cache) -> None:
    provider = load_provider("starrocks")
    found = provider.get(request_)
    path = cache / "qa.id_token"
    assert found.variables == {
        "STARROCKS_USER": "jdoe-id",
        "STARROCKS_DEV_NAME": "jdoe",
        "STARROCKS_HOST": "db",
        "STARROCKS_PORT": "9030",
        "STARROCKS_ID_TOKEN_FILE": str(path),
        "STARROCKS_QA_HOST": "db",
        "STARROCKS_QA_ID_TOKEN_FILE": str(path),
    }
    for file in (path, cache / "qa.json"):
        assert stat.S_IMODE(file.stat().st_mode) == 0o600
    saved = json.loads((cache / "qa.json").read_text())
    assert path.read_text() == saved["id_token"]
    # What bin/starrocks-auth reads.
    assert set(saved) == {
        "username",
        "access_token",
        "expires_at",
        "id_token",
        "refresh_token",
        "refresh_expires_at",
    }
    # The next command needs neither a browser nor a person.
    again = provider.get(replace(request_, interactive=False))
    assert again.variables == found.variables
    assert provider.expiry(request_) == again.expires_at
    assert keycloak.grants == ["authorization_code"]


def test_a_token_about_to_end_is_refreshed(keycloak, request_, cache) -> None:
    provider = StarRocksProvider()
    keycloak.lifetime = 300
    provider.get(request_)
    old = (cache / "qa.id_token").read_text()
    keycloak.lifetime = 3600
    provider.get(replace(request_, interactive=False))
    assert keycloak.grants == ["authorization_code", "refresh_token"]
    assert (cache / "qa.id_token").read_text() != old


def test_a_session_that_is_over_needs_a_browser(keycloak, request_) -> None:
    provider = StarRocksProvider()
    keycloak.lifetime = 20
    provider_login = replace(request_, interactive=False)
    with pytest.raises(NotLoggedInError):
        provider.get(provider_login)
    keycloak.lifetime = 40
    provider.get(request_)
    keycloak.fail_refresh = 400
    # Still good for a short command.
    provider.get(provider_login)
    keycloak.lifetime = 3600
    provider.get(request_)
    assert keycloak.grants[-2:] == ["refresh_token", "authorization_code"]


def test_an_outage_is_not_a_lost_session(
    keycloak, request_, capsys, monkeypatch
) -> None:
    provider = StarRocksProvider()
    keycloak.lifetime = 300
    provider.get(request_)
    keycloak.fail_refresh = 502
    provider.get(request_)
    assert "4 minutes left" in capsys.readouterr().err
    monkeypatch.setattr(starrocks, "EXPIRY_BUFFER_SECONDS", 400)
    with pytest.raises(GerefaError, match="HTTP 502") as error:
        provider.get(request_)
    assert not isinstance(error.value, NotLoggedInError)
    assert "authorization_code" not in keycloak.grants[1:]


def test_a_wrong_clock_is_not_a_missing_name(keycloak, request_) -> None:
    keycloak.lifetime = 10
    with pytest.raises(GerefaError, match="clock"):
        StarRocksProvider().get(request_)


def test_status_wants_a_starrocks_name(keycloak, request_) -> None:
    keycloak.user = None
    with pytest.raises(GerefaError):
        StarRocksProvider().get(request_)
    with pytest.raises(NotLoggedInError):
        StarRocksProvider().expiry(request_)


def test_a_user_without_a_starrocks_name_is_told(keycloak, request_) -> None:
    keycloak.user = None
    with pytest.raises(GerefaError, match="no StarRocks username"):
        StarRocksProvider().get(request_)


def damaged(exp: object) -> bytes:
    body = base64.urlsafe_b64encode(json.dumps({"exp": exp}).encode()).decode()
    token = f"head.{body}.signature"
    saved = {"username": "x", "access_token": token, "expires_at": 1, "id_token": token}
    return json.dumps(saved).encode()


@pytest.mark.parametrize("text", [b"", b"{}", b"\xff\xfe", damaged(None), damaged("x")])
def test_a_damaged_cache_means_a_new_login(keycloak, request_, cache, text) -> None:
    cache.mkdir()
    (cache / "qa.json").write_bytes(text)
    with pytest.raises(NotLoggedInError):
        StarRocksProvider().expiry(request_)
    StarRocksProvider().get(request_)
    assert keycloak.grants == ["authorization_code"]


def test_ci_has_no_personal_login(request_) -> None:
    services = {"starrocks": {"host": "db", "port": 9030}}
    with pytest.raises(UnavailableError):
        StarRocksProvider().expiry(replace(request_, services=services))


@pytest.mark.parametrize(
    ("username", "name"),
    [
        ("JDoe@mit.edu", "jdoe"),
        ("j.doe@mit.edu", "j_doe_mit_edu_1234abcd"),
        ("jdoe@example.org", "jdoe_example_org_1234abcd"),
        ("jdoe@mit.edu.example.org", "jdoe_mit_edu_example_org_1234abcd"),
    ],
)
def test_dev_names_match_the_old_script(username: str, name: str) -> None:
    found = {"preferred_username": username, "sub": "1234-ABCD-5678"}
    assert dev_name(found) == name


def wait_for(check) -> None:
    deadline = time.monotonic() + 5
    while not check():
        assert time.monotonic() < deadline
        time.sleep(0.01)


@pytest.fixture
def near(request_, monkeypatch) -> CredentialRequest:
    """StarRocks that this machine can reach, and renewal checks that don't wait."""
    monkeypatch.setattr(starrocks, "reachable", lambda *_: True)
    monkeypatch.setattr(starrocks, "RENEWAL_CHECK_SECONDS", 0.02)
    return request_


def test_a_long_command_keeps_a_fresh_token(keycloak, near, cache, capsys) -> None:
    path = cache / "qa.id_token"
    keycloak.lifetime = 300
    StarRocksProvider().get(near)
    old = path.read_text()
    with StarRocksProvider().beside(near) as variables:
        assert variables == {}
        keycloak.fail_refresh = 502
        wait_for(lambda: len(keycloak.grants) > 4)
        assert path.read_text() == old
        keycloak.lifetime = 3600
        keycloak.fail_refresh = 0
        wait_for(lambda: path.read_text() != old)
        sent = len(keycloak.grants)
        # bin/starrocks-auth can renew the login without writing this file.
        path.write_text("old")
        wait_for(lambda: path.read_text() != "old")
        assert len(keycloak.grants) == sent
    # One warning for the whole outage.
    assert capsys.readouterr().err.count("Couldn't renew") == 1
    assert "authorization_code" not in keycloak.grants[1:]


def test_renewal_stops_with_the_command(keycloak, near) -> None:
    keycloak.lifetime = 300
    StarRocksProvider().get(near)
    with StarRocksProvider().beside(near):
        wait_for(lambda: len(keycloak.grants) > 2)
    wait_for(lambda: not any("_keep_fresh" in t.name for t in threading.enumerate()))


def test_an_ended_session_is_reported(keycloak, near, capsys) -> None:
    keycloak.lifetime = 300
    StarRocksProvider().get(near)
    capsys.readouterr()
    with StarRocksProvider().beside(near):
        keycloak.fail_refresh = 400
        found: list[str] = []
        wait_for(lambda: found.append(capsys.readouterr().err) or any(found))
    assert "Keycloak's session is over" in "".join(found)


def test_out_of_reach_means_a_tunnel(keycloak, request_, monkeypatch) -> None:
    targets = []

    @contextlib.contextmanager
    def fake(target, *, interactive):
        targets.append((target, interactive))
        yield 19030

    monkeypatch.setattr(starrocks, "reachable", lambda *_: False)
    monkeypatch.setattr(starrocks, "open_tunnel", fake)
    with (
        pytest.raises(GerefaError, match="can't reach StarRocks in qa at db"),
        StarRocksProvider().beside(request_),
    ):
        pass
    service = {
        **request_.services["starrocks"],
        "cluster": "data-qa",
        "tunnel_port": 19030,
    }
    settings = {**request_.settings, "namespace": "sr", "kubernetes_service": "fe"}
    asked = replace(
        request_, services={"starrocks": service}, settings=settings, kubeconfig="k"
    )
    with StarRocksProvider().beside(asked) as variables:
        assert variables == {
            "STARROCKS_HOST": "127.0.0.1",
            "STARROCKS_PORT": "19030",
            "STARROCKS_QA_HOST": "127.0.0.1",
            "DBT_STARROCKS_HOST": "127.0.0.1",
            "DBT_STARROCKS_PORT": "19030",
        }
    assert targets == [(Target("data-qa", "sr", "fe", 9030, 19030, "k"), True)]
