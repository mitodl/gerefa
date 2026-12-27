"""MIT Open Learning's distribution of gerefa."""

from importlib.resources import files

from gerefa import Distribution, run

DISTRIBUTION = Distribution(
    name="ol",
    registry=files("ol_cli") / "registry.toml",
    # local-dev already reads this variable, so both spellings have to agree.
    workspace_variables=("MITOL_WORKSPACE_ROOT",),
)


def main() -> None:
    """Run the `ol` command."""
    run(DISTRIBUTION)
