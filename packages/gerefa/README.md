# gerefa

The core of an organization's command line. A distribution supplies a name and a data file, and the organization's repos supply the commands.

## Declare a command

Add a table to the repo's `pyproject.toml`:

```toml
[tool.gerefa.commands."model run"]
run = "my_tools.models:app"
help = "Build models"
effect = "write"
project = "src/my_tools"
credentials = ["warehouse", { name = "cluster", role = "admin" }]
env = { mode = "single", allowed = ["local", "qa", "production"], default = "local" }
```

| Key | Meaning |
| --- | --- |
| name | A group from the distribution's registry, then one or more words |
| `run` | `module:attribute`, called with no arguments, or `script:<name>` for a console script the project installs |
| `help` | One line for the command list |
| `effect` | `read`, `write` or `destructive` |
| `project` | The folder with the command's own `pyproject.toml`, if it isn't the repo root |
| `args` | Arguments to put before the caller's. `{target}`, `{from}`, `{to}` and `{data}` become environment names |
| `credentials` | Credentials from the registry, each with an optional role |
| `env` | Which environments the command accepts |

The command runs with `uv run --project <project> --frozen`, so the repo needs a current `uv.lock`. Its directory, output, signals and exit code are the caller's. The repo doesn't need `gerefa` as a dependency.

The project must install the module that `run` names, so it needs a `[build-system]`. A loose file beside `pyproject.toml` can't be imported.

### Environments

| `mode` | Options the caller uses |
| --- | --- |
| `none` | None. `--env` is an error |
| `single` | `--env`, and `--data-env` if `data_allowed` is set |
| `pair` | `--from` and `--to` |
| `all` | None. The command covers every environment |

These options are removed before the command sees its arguments. Everything after `--` is left alone.

## What the command receives

| Variable | Value |
| --- | --- |
| `GEREFA_ENV` | The environment, in `single` mode |
| `GEREFA_ENV_DATA`, `GEREFA_ENV_FROM`, `GEREFA_ENV_TO` | The other environments, when they apply |
| `GEREFA_CONTEXT` | JSON with the service endpoints for those environments, and the shared services |
| `GEREFA_APPLY` | For destructive commands, `1` if the caller passed `--apply`, otherwise `0` |
| `GEREFA_WORKSPACE_ROOT` | Where the repos are checked out |

Credentials arrive as the variables their provider sets. In `pair` mode, a credential that follows the environment arrives twice, with `_FROM` and `_TO` added to each name.

A destructive command must preview its changes and change nothing when `GEREFA_APPLY` is `0`. The core can't enforce that.

`-h` and `--help` are reserved. They run the command without an environment, credentials or `--apply`, so that help works before a login.

Exit codes are `0` for success, `1` when a check found a problem and `2` for a usage error.

## Make a distribution

```python
from importlib.resources import files

from gerefa import Distribution, run


def main() -> None:
    run(Distribution(name="acme", registry=files("acme_cli") / "registry.toml"))
```

```toml
# registry.toml
workspace_root = "~/code/acme"

[environments]
qa = "QA"
production = "Production"

[repos]
tools = "https://github.com/acme/tools"

[groups]
model = { help = "Develop and check models", repos = ["tools"] }

[services.warehouse.environments]
qa = { host = "warehouse.qa.example.com" }
production = { host = "warehouse.example.com" }

[credentials.warehouse]
provider = "environment"
environment = "target"
roles = ["readonly", "admin"]
default_role = "readonly"
settings = { WAREHOUSE_TOKEN = "WAREHOUSE_{environment}_{role}" }
```

A credential's `environment` is where it comes from. `target` follows the command's environment. A fixed name is for credentials that always come from one place, whichever environment they are used on.

### Logging in

`<name> login <credential> --env qa --role developer` gets a credential ahead of time. Commands also log in by themselves when they need to and someone is at the terminal. `<name> status` shows which credentials are valid and when they expire, and never logs in. It exits `1` if one can't be checked.

### Reaching clusters

With a `[clusters]` table, `<name> cluster kubeconfig` writes a kubeconfig that covers every EKS cluster in one AWS account. It needs `aws` and `kubectl`.

```toml
[credentials.aws]
provider = "vault-aws"
environment = "production"
roles = ["readonly", "developer"]
default_role = "developer"
settings = { mount = "aws", aws_role = "eks-{role}" }

[clusters]
credential = "aws"
region = "us-east-1"
kubeconfig = "~/.kube/acme.yaml"
readonly_role = "readonly"
admin_role_prefix = "{cluster}-admin"
```

- kubectl gets each token by running `<name> cluster token`, so install the command somewhere permanent first. The kubeconfig holds its full path.
- No cluster is the default unless you pass `--current-context`, so a bare `kubectl` can't reach one by accident.
- `--with-readonly` adds a read-only context for each cluster, e.g. for an agent.
- `--role admin` assumes each cluster's admin role with your own AWS identity, not with Vault's credentials. It is offered only if `admin_role_prefix` is set.
- `replaces` names an older script by its path. `--remove-old` removes that script's entries from `~/.kube/config` and keeps a backup.

### Setting up a machine

With `[profiles]`, `<name> doctor --profile web` checks a machine, and `<name> setup --profile web` installs what is missing and clones the repos.

```toml
[machine]
docker_memory_gb = 12

[machine.docker_packages]
debian = ["docker.io", "docker-buildx", "docker-compose"]

[machine.tools]
git = { package = "git" }
kubectl = { version = "1.37.4", minimum = "1.28", version_args = ["version", "--client"] }
aws = { version = "2.44.3", mise = "aws-cli" }

[profiles.web]
help = "Work on the web apps"
tools = ["git", "kubectl"]
repos = ["tools"]
docker = true
next_steps = ["Run ./start.sh in tools"]
```

- `doctor` installs nothing and never logs in. Like `status`, it deletes a cached Vault token that Vault has rejected. It exits `1` if it finds a problem. A warning, such as a login that has expired, doesn't count.
- `setup` prints its plan and asks before it changes anything. Working out the plan can download pyinfra to uv's cache. `--yes` skips the question. A second run has nothing left to do.
- It works on macOS (Apple silicon, with Homebrew), Debian, Ubuntu, Arch and what is based on them.
- [mise](https://mise.jdx.dev) installs the tools that have a `version`. A `package` comes from the platform's own package manager, through [pyinfra](https://pyinfra.com), as mise does if it isn't there. On Debian and Ubuntu, mise comes from `extrepo`.
- A tool that is already there and new enough is left alone. One that an earlier `setup` installed follows the `version` given here. mise's file is `~/.config/mise/conf.d/<name>.toml`, and a version in your own `config.toml` wins over it.
- Docker is installed on Linux only. On a Mac or WSL, `setup` says which app to install.
- Profiles can be combined by repeating `--profile`, or set in `profiles` in `~/.config/<name>/config.toml`.

## Extend it

Both extension points are Python entry points, installed beside the distribution:

- `gerefa.credential_providers`: a class with two methods. `get(request)` returns a `Credential`, and `expiry(request)` says when it ends without creating one. The core includes `environment`, which copies variables that are already set. Use it in pipelines. Each source name must contain `{environment}` and `{role}`, so with the registry above a QA run reads `WAREHOUSE_QA_READONLY`. The source variables stay visible to the command, so give a pipeline only the ones it needs.

  It also includes `vault`, which logs in to HashiCorp Vault with a browser and sets `VAULT_ADDR` and `VAULT_TOKEN`. The role is Vault's OIDC role, which must allow the redirect address `http://localhost:8250/oidc/callback`. The address is the `url` of the registry service called `vault`, or the one named by the `service` setting. Tokens are cached in `VAULT_TOKEN_CACHE_DIR`, `$XDG_CACHE_HOME/vault` or `~/.cache/vault`, and every command shares them. `login vault` also saves the token to `~/.vault-token` for the `vault` command.

  A pipeline sets `VAULT_AWS_AUTH_ROLE` to a role of Vault's AWS auth method, and `vault` then logs in with the AWS credentials the pipeline already has. It writes nothing to disk. This needs `gerefa[aws]`.

  `vault-aws` gets AWS credentials from the Vault AWS secrets engine at `mount`. `{role}` in the `aws_role` setting stands for the role, and the Vault login uses the OIDC role of the same name. They are cached in `$XDG_CACHE_HOME/gerefa/aws` or `~/.cache/gerefa/aws`.

  `concourse` logs in with Concourse's own command, `fly`, and installs it if it isn't there. The role is the Concourse team. The `target` setting is the name `fly` saves the login under, which commands get as `FLY_TARGET`. The `hint` setting is shown before the browser opens.

  For a login of your own through Keycloak, `gerefa.oidc` has the browser login and the refresh. Your provider adds the variables its commands read, and `clears` the ones that an earlier login may have left in the shell. `ol_cli.starrocks` is an example.

  A provider can also have `beside(request)`, a context manager that stays open while the command runs, in a process of its own. Use it to renew a login that is shorter than the command, or to hold a tunnel open. The variables it gives replace the credential's own. `gerefa.tunnel` opens a tunnel with `kubectl port-forward`.
- `gerefa.extensions`: a [cyclopts](https://cyclopts.readthedocs.io) app or function to add as a top-level command.

`<name> commands --json` describes every command, its repo, effect, environments and credentials.
