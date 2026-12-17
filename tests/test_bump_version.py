from __future__ import annotations

import json

import pytest

from scripts import bump_version


@pytest.mark.parametrize(
    ("current", "requested", "expected"),
    [
        ("0.2.0", "dev", "0.2.1-dev.1"),
        ("0.2.1-dev.1", "dev", "0.2.1-dev.2"),
        ("0.2.1-dev.2", "release-patch", "0.2.1"),
        ("0.2.1", "release-patch", "0.2.2"),
        ("0.2.1-dev.2", "release-minor", "0.3.0"),
        ("0.2.1", "release-major", "1.0.0"),
        ("0.2.0", "2.4.6-dev.3", "2.4.6-dev.3"),
        ("0.2.0", "2.4.6.dev3", "2.4.6-dev.3"),
    ],
)
def test_next_version(current: str, requested: str, expected: str) -> None:
    assert bump_version._next_version(current, requested) == expected


def test_version_declarations_are_in_sync() -> None:
    assert bump_version.main(["--check"]) == 0


def test_bump_preserves_minimum_python_dependency() -> None:
    current = bump_version._current_version(bump_version._read("pyproject.toml"))
    new = bump_version._next_version(current, "release-patch")
    updated = bump_version._updated_files(current, new)
    metadata = json.loads(updated["ida-plugin.json"])
    assert metadata["plugin"]["pythonDependencies"] == [f"ida-nexus>={new}"]
