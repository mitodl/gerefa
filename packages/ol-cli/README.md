# ol-cli

The `ol` command: MIT Open Learning's distribution of [gerefa](https://github.com/mitodl/gerefa).

`registry.toml` lists our environments, repos, command groups and service endpoints. Nothing in it is secret. The only code here is the StarRocks login, which follows rules that only we have.

A command that uses StarRocks gets its login renewed for as long as Keycloak allows. If the command can't reach StarRocks directly, `ol` opens a tunnel with `kubectl`. That needs `ol cluster kubeconfig`, and the `developer` role for the `aws-eks` login.

Settings are read in this order, and a later one wins:

1. The defaults in `registry.toml`
2. `~/.config/ol/config.toml`
3. `MITOL_WORKSPACE_ROOT`, then `OL_WORKSPACE_ROOT`

```toml
# ~/.config/ol/config.toml
workspace_root = "~/src"
repos = { lehrer = "~/elsewhere/lehrer" }
profiles = ["learn"]
```

## Set up a machine

Install [uv](https://docs.astral.sh/uv/) and this package, then:

```sh
ol setup --profile learn
ol doctor --profile learn
```

The profiles are `learn`, `data`, `infra` and `openedx`. `registry.toml` has the only list of the tools they need.
