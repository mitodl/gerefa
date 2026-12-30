# gerefa

One command for the tools an organization's repos already have. Each repo declares its commands in its own `pyproject.toml`, and `gerefa` finds them, picks the environment, gets the credentials and runs each command in that repo's own Python environment.

This repo has two packages:

- [`gerefa`](packages/gerefa) is the core. It has no organization's hostnames, accounts or commands in it.
- [`ol-cli`](packages/ol-cli) is MIT Open Learning's distribution, which provides the `ol` command.

A gerefa (reeve) carried out the business of the witan, the Old English king's council, in his own district. [witan](https://github.com/mitodl/agent-kit) is our tool for shared memory and coordination.

## Status

Early. Running repo commands, logging in to Vault, reaching EKS clusters and setting up a machine work. Local stacks aren't here yet, and nothing is on PyPI.

## Try it

```sh
uv sync
uv run ol --help
uv run ol commands
```

`ol` looks for checkouts in `~/code/mitodl`. Set `OL_WORKSPACE_ROOT` if yours are somewhere else.

To install `ol` from GitHub:

```sh
uv tool install "git+https://github.com/mitodl/gerefa#subdirectory=packages/ol-cli"
```

## Development

```sh
uv run pytest
uv run mypy
uv run prek run --all-files
```

A test fails if the core mentions MIT or our hostnames. Put that data in `packages/ol-cli/src/ol_cli/registry.toml`.

## Release

Both packages have the same version, and a tag publishes them to PyPI.

1. In a pull request, set the new version in both `pyproject.toml` files and in `ol-cli`'s `gerefa==` dependency, then run `uv lock`.
2. After it merges, tag that commit on `main`, e.g. `git tag v0.2.0 && git push origin v0.2.0`.

Before the first release, someone has to do this once:

1. In this repo's settings, create the environments `pypi-gerefa` and `pypi-ol-cli`. Limit both to tags that match `v*`, and require a reviewer, with "Prevent self-review" on. Without that, anyone who can push here can publish alone.
2. On PyPI, add a pending trusted publisher for each project, with owner `mitodl`, repository `gerefa` and workflow `release.yml`. `gerefa` uses the environment `pypi-gerefa`, and `ol-cli` uses `pypi-ol-cli`.

## License

BSD-3-Clause
