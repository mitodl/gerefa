"""Run a command in this process."""

from gerefa.app import build_app
from gerefa.catalog import load_catalog
from gerefa.config import load_settings
from gerefa.registry import Registry


def run_command(registry: Registry, *tokens: str, interactive: bool = False) -> object:
    settings = load_settings("demo", registry)
    catalog = load_catalog(registry, settings)
    app = build_app("demo", registry, settings, catalog, interactive=interactive)
    return app(tokens, exit_on_error=False, result_action="return_value")
