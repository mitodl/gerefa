"""`cluster kubeconfig` and `cluster token`: reach EKS clusters with kubectl."""

import json
import os
import re
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Annotated, Any

from cyclopts import App, Parameter

from gerefa.cache import write_private
from gerefa.credentials import CredentialRequest, load_provider
from gerefa.dispatch import choose
from gerefa.errors import GerefaError, UsageError
from gerefa.registry import Clusters, Registry

ADMIN = "admin"
MAX_AWS_CALLS = 6
RUN_TIMEOUT_SECONDS = 120
API_VERSION = "client.authentication.k8s.io/v1beta1"


@dataclass(frozen=True)
class Cluster:
    """What kubectl needs to reach one cluster."""

    name: str
    server: str
    authority: str
    # The IAM role to assume for admin access.
    admin_role: str | None = None


def _run(
    argv: list[str], environ: dict[str, str] | None = None, *, may_prompt: bool = True
) -> str:
    """Run a program and return its output.

    Unless it may prompt, it gets no terminal, because `aws` asks for an MFA code
    there even when its input is closed.
    """
    try:
        done = subprocess.run(
            argv,
            env=environ,
            stdin=None if may_prompt else subprocess.DEVNULL,
            start_new_session=not may_prompt,
            capture_output=True,
            text=True,
            check=False,
            timeout=RUN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired as error:
        msg = f"`{' '.join(argv[:3])}` took more than {RUN_TIMEOUT_SECONDS} seconds"
        raise GerefaError(msg) from error
    except FileNotFoundError as error:
        msg = f"can't run {argv[0]}. Is it installed?"
        raise GerefaError(msg) from error
    if done.returncode:
        reason = done.stderr.strip() or f"exit code {done.returncode}"
        msg = f"`{' '.join(argv[:3])}` failed: {reason}"
        raise GerefaError(msg)
    return done.stdout


def _environ(
    registry: Registry, spec: Clusters, role: str, interactive: bool
) -> dict[str, str]:
    """Return the environment to run `aws` in, with credentials for this role."""
    credential = registry.credentials[spec.credential]
    source = credential.environment
    request = CredentialRequest(
        name=spec.credential,
        environment=source,
        role=role,
        interactive=interactive,
        settings=credential.settings,
        services=registry.endpoints(source) | registry.shared(),
    )
    found = load_provider(credential.provider).get(request)
    # A profile that isn't in this person's AWS config makes `aws` fail, even when
    # it has the credentials it needs.
    profiles = {"AWS_PROFILE", "AWS_DEFAULT_PROFILE"}
    kept = {name: value for name, value in os.environ.items() if name not in profiles}
    return kept | dict(found.variables)


def _eks(spec: Clusters, *arguments: str) -> list[str]:
    return ["aws", "eks", *arguments, "--region", spec.region, "--output", "json"]


def _describe(
    spec: Clusters, environ: dict[str, str], admin: bool, name: str
) -> Cluster:
    text = _run(_eks(spec, "describe-cluster", "--name", name), environ)
    detail = json.loads(text)["cluster"]
    role = None
    if admin:
        text = _run(_eks(spec, "list-access-entries", "--cluster-name", name), environ)
        prefix = str(spec.admin_role_prefix).replace("{cluster}", name)
        roles = [
            entry
            for entry in json.loads(text)["accessEntries"]
            if entry.split("/")[-1].startswith(prefix)
        ]
        if len(roles) != 1:
            msg = f"cluster {name} has {len(roles)} roles called {prefix}*, not one"
            raise GerefaError(msg)
        role = roles[0]
    authority = detail["certificateAuthority"]["data"]
    return Cluster(name, detail["endpoint"], authority, role)


def find_clusters(
    spec: Clusters, environ: dict[str, str], admin: bool
) -> list[Cluster]:
    """Ask AWS for every cluster, and for each one's admin role if it is needed."""
    names = sorted(json.loads(_run(_eks(spec, "list-clusters"), environ))["clusters"])
    describe = partial(_describe, spec, environ, admin)
    with ThreadPoolExecutor(MAX_AWS_CALLS) as pool:
        return list(pool.map(describe, names))


def build_kubeconfig(
    clusters: list[Cluster],
    role: str,
    program: Path,
    *,
    readonly_role: str | None = None,
    current: str | None = None,
) -> dict[str, Any]:
    """Describe the clusters to kubectl.

    Without `current` no cluster is the default, so a bare `kubectl` can't reach a
    deployed cluster by accident.
    """

    def user(cluster: Cluster, as_role: str) -> dict[str, Any]:
        arguments = ["cluster", "token", cluster.name, "--role", as_role]
        if as_role == ADMIN and cluster.admin_role:
            arguments += ["--admin-role", cluster.admin_role]
        return {
            "name": f"{cluster.name}-{as_role}",
            "user": {
                "exec": {
                    "apiVersion": API_VERSION,
                    "command": str(program),
                    "args": arguments,
                    "interactiveMode": "IfAvailable",
                    "provideClusterInfo": False,
                }
            },
        }

    def context(name: str, cluster: Cluster, as_role: str) -> dict[str, Any]:
        return {
            "name": name,
            "context": {"cluster": cluster.name, "user": f"{cluster.name}-{as_role}"},
        }

    contexts = [context(c.name, c, role) for c in clusters]
    users = [user(c, role) for c in clusters]
    if readonly_role and readonly_role != role:
        contexts += [
            context(f"{c.name}-{readonly_role}", c, readonly_role) for c in clusters
        ]
        users += [user(c, readonly_role) for c in clusters]
    names = [c["name"] for c in contexts]
    if current is not None and current not in names:
        msg = f"there is no context {current!r}. Choose from: {', '.join(names)}"
        raise UsageError(msg)
    config: dict[str, Any] = {
        "apiVersion": "v1",
        "kind": "Config",
        "clusters": [
            {
                "name": c.name,
                "cluster": {
                    "server": c.server,
                    "certificate-authority-data": c.authority,
                },
            }
            for c in clusters
        ],
        "contexts": contexts,
        "users": users,
    }
    if current:
        config["current-context"] = current
    return config


def _read(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    text = _run(
        ["kubectl", "config", "view", "--raw", "-o", "json", "--kubeconfig", str(path)],
        # kubectl may be a mise shim, which would download a version that is missing.
        {**os.environ, "MISE_AUTO_INSTALL": "false"},
    )
    config: dict[str, Any] = json.loads(text)
    return config


def _arguments(user: dict[str, Any]) -> list[str]:
    helper = (user.get("user") or {}).get("exec") or {}
    return [str(argument) for argument in helper.get("args") or []]


def _is_replaced(user: dict[str, Any], spec: Clusters) -> bool:
    """Whether this user logs in with the script that `cluster token` replaces."""
    arguments = _arguments(user)
    return bool(
        spec.replaces and arguments and arguments[0].endswith(f"/{spec.replaces}")
    )


def has_replaced(path: Path, spec: Clusters) -> bool:
    """Whether a kubeconfig still has entries that use the old script."""
    return any(_is_replaced(user, spec) for user in _read(path).get("users") or [])


def _is_ours(user: dict[str, Any], spec: Clusters) -> bool:
    return _arguments(user)[:2] == ["cluster", "token"] or _is_replaced(user, spec)


def _says_kubeconfig(text: str) -> bool:
    """Whether a file calls itself one. kubectl reads any YAML as an empty one."""
    try:
        data = json.loads(text)
    except ValueError:
        return bool(re.search(r"""^kind:\s*["']?Config["']?\s*$""", text, re.MULTILINE))
    return isinstance(data, dict) and data.get("kind") == "Config"


def _check_replaceable(path: Path, spec: Clusters) -> None:
    """Refuse to overwrite anything but a kubeconfig that these commands wrote."""
    try:
        text = path.read_text("utf-8")
    except FileNotFoundError:
        return
    except (OSError, UnicodeDecodeError) as error:
        msg = f"{path} isn't a kubeconfig: {error}. Choose another file with --output"
        raise UsageError(msg) from error
    if not text.strip():
        return
    if not _says_kubeconfig(text):
        msg = f"{path} isn't a kubeconfig. Choose another file with --output"
        raise UsageError(msg)
    config = _read(path)
    users = {u["name"] for u in config.get("users") or [] if _is_ours(u, spec)}
    contexts = config.get("contexts") or []
    ours = [c for c in contexts if c["context"].get("user") in users]
    clusters = {c["context"].get("cluster") for c in ours}
    others = {
        *(u["name"] for u in config.get("users") or [] if u["name"] not in users),
        *(c["name"] for c in contexts if c not in ours),
        *(c["name"] for c in config.get("clusters") or [] if c["name"] not in clusters),
    }
    if others:
        msg = (
            f"{path} has entries this command didn't write "
            f"({', '.join(sorted(others))}). Choose another file with --output"
        )
        raise UsageError(msg)


def remove_replaced(path: Path, spec: Clusters) -> tuple[list[str], Path | None]:
    """Remove the old script's entries, and return their contexts and a backup."""
    config = _read(path)
    users = {u["name"] for u in config.get("users") or [] if _is_replaced(u, spec)}
    if not users:
        return [], None
    contexts = config.get("contexts") or []
    old = [c for c in contexts if c["context"].get("user") in users]
    names = [c["name"] for c in old]
    in_use = {c["context"].get("cluster") for c in contexts if c not in old}
    clusters = {c["context"].get("cluster") for c in old} - in_use
    backup = path.with_name(f"{path.name}.bak-{datetime.now(UTC):%Y%m%dT%H%M%S}")
    # Private before it has content, which can include another cluster's key.
    backup.touch(mode=0o600, exist_ok=False)
    shutil.copyfile(path, backup)
    config["users"] = [u for u in config["users"] if u["name"] not in users]
    config["contexts"] = [c for c in contexts if c not in old]
    config["clusters"] = [
        c for c in config.get("clusters") or [] if c["name"] not in clusters
    ]
    if config.get("current-context") in names:
        config["current-context"] = ""
    write_private(path.resolve(), json.dumps(config, indent=2) + "\n")
    return names, backup


def _may_prompt(interactive: bool) -> bool:
    """Whether kubectl, which runs `cluster token`, has a person to ask."""
    if not (text := os.environ.get("KUBERNETES_EXEC_INFO")):
        return interactive
    try:
        asked = json.loads(text)["spec"].get("interactive", False)
    except (ValueError, KeyError, TypeError, AttributeError):
        return False
    return bool(asked) and not os.environ.get("CI")


def add_commands(app: App, name: str, registry: Registry, interactive: bool) -> None:
    """Add the `cluster` commands, if the registry says where the clusters are."""
    spec = registry.clusters
    if spec is None:
        return
    credential = registry.credentials[spec.credential]
    roles = [*credential.roles, *([ADMIN] if spec.admin_role_prefix else [])]
    cluster = App(name="cluster", help="Reach Kubernetes clusters.")
    app.command(cluster)

    @cluster.command(name="kubeconfig")
    def kubeconfig(
        *,
        role: str | None = None,
        with_readonly: Annotated[bool, Parameter(negative=())] = False,
        current_context: str | None = None,
        output: Path | None = None,
        remove_old: Annotated[bool, Parameter(negative=())] = False,
    ) -> None:
        """Write a kubeconfig that covers every cluster.

        :param role: The access to have. `admin` uses your own AWS identity.
        :param with_readonly: Also add a read-only context for each cluster.
        :param current_context: The context a bare `kubectl` uses. None by default.
        :param output: The file to write. It is replaced.
        :param remove_old: Remove entries that use the old login from kubectl's own
            config file. A backup is kept beside it.
        """
        role = choose("--role", role or credential.default_role, roles)
        path = (output or Path(spec.kubeconfig)).expanduser()
        default = Path.home() / ".kube" / "config"
        # A Mac can spell one file in several ways, so compare the files themselves.
        same = path.exists() and default.exists() and path.samefile(default)
        if remove_old and same:
            msg = f"--remove-old changes {default}, so --output has to be another file"
            raise UsageError(msg)
        _check_replaceable(path, spec)
        lowest = spec.readonly_role
        # Finding clusters only reads, and no AWS credentials are issued for admin.
        looking = lowest if role == ADMIN else role
        environ = _environ(registry, spec, looking, interactive)
        clusters = find_clusters(spec, environ, admin=role == ADMIN)
        if not clusters:
            msg = f"there are no clusters in {spec.region}"
            raise GerefaError(msg)
        program = Path(shutil.which(sys.argv[0]) or sys.argv[0]).absolute()
        config = build_kubeconfig(
            clusters,
            role,
            program,
            readonly_role=lowest if with_readonly else None,
            current=current_context,
        )
        path.parent.mkdir(parents=True, exist_ok=True)
        # Something else may have written to it during the login.
        _check_replaceable(path, spec)
        write_private(path.resolve(), json.dumps(config, indent=2) + "\n")
        print(f"{name}: wrote {len(clusters)} clusters to {path}", file=sys.stderr)
        for entry in config["contexts"]:
            print(entry["name"])
        if remove_old:
            removed, backup = remove_replaced(default, spec)
            if removed:
                print(
                    f"{name}: removed {', '.join(removed)} from {default}. "
                    f"The backup is {backup}",
                    file=sys.stderr,
                )
        elif has_replaced(default, spec):
            print(
                f"{name}: {default} still has entries that use {spec.replaces}. "
                f"Run this again with --remove-old to remove them",
                file=sys.stderr,
            )

    @cluster.command(name="token")
    def token(
        cluster_name: str, *, role: str | None = None, admin_role: str | None = None
    ) -> None:
        """Print a token for one cluster. kubectl runs this by itself.

        :param cluster_name: The cluster to get a token for.
        :param role: The access to have.
        :param admin_role: The IAM role to assume, for admin access.
        """
        role = choose("--role", role or credential.default_role, roles)
        may_prompt = _may_prompt(interactive)
        asked = _eks(spec, "get-token", "--cluster-name", cluster_name)
        if role == ADMIN:
            if admin_role is None:
                msg = "--admin-role is required with --role admin"
                raise UsageError(msg)
            environ = dict(os.environ)
            asked += ["--role-arn", admin_role]
        else:
            environ = _environ(registry, spec, role, may_prompt)
        print(_run(asked, environ, may_prompt=may_prompt), end="")
