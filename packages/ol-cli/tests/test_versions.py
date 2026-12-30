"""The two packages are released together."""

import tomllib
from pathlib import Path

PACKAGES = Path(__file__).parents[2]


def project(name: str) -> dict[str, object]:
    text = (PACKAGES / name / "pyproject.toml").read_text("utf-8")
    found: dict[str, object] = tomllib.loads(text)["project"]
    return found


def test_both_packages_and_the_dependency_have_the_same_version() -> None:
    version = project("gerefa")["version"]
    assert project("ol-cli")["version"] == version
    assert project("ol-cli")["dependencies"] == [f"gerefa=={version}"]
