import importlib.util
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

import ida_nexus


def test_public_api_is_explicit_and_importable() -> None:
    assert ida_nexus.__all__ == sorted(ida_nexus.__all__)
    assert len(ida_nexus.__all__) == len(set(ida_nexus.__all__))
    assert set(ida_nexus.__all__).issubset(dir(ida_nexus))
    for name in ida_nexus.__all__:
        assert getattr(ida_nexus, name) is not None
    with pytest.raises(AttributeError):
        _ = ida_nexus._definitely_missing_export  # type: ignore[attr-defined]


@pytest.mark.parametrize(
    "statement",
    [
        "import ida_nexus",
        "from ida_nexus import DatabaseHandle, DatabaseOpenOptions, NexusError, RemoteError",
        "import ida_nexus.cli.python",
    ],
)
def test_lazy_package_exports_skip_optional_submodules(statement: str) -> None:
    code = (
        f"{statement}\n"
        "import sys\n"
        "forbidden = (\n"
        "    'ida_nexus._remote',\n"
        "    'ida_nexus.reference',\n"
        "    'ida_nexus.manager',\n"
        "    'importlib.metadata',\n"
        "    'urllib.request',\n"
        ")\n"
        "loaded = [name for name in forbidden if name in sys.modules]\n"
        "assert not loaded, f'unexpected eager imports: {loaded}'\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize(
    "code",
    [
        (
            "import ida_nexus.reference\n"
            "from ida_nexus.reference import reference, get_ida_domain_version, cli\n"
            "assert callable(cli) and callable(get_ida_domain_version)\n"
            "assert ida_nexus.reference('Names.get_at') == reference('Names.get_at')\n"
        ),
        (
            "import ida_nexus\n"
            "from ida_nexus import reference\n"
            "from ida_nexus.reference import reference as module_reference\n"
            "assert ida_nexus.reference is reference is module_reference\n"
        ),
        (
            "import ida_nexus._server\n"
            "from ida_nexus import reference, register_reference, unregister_reference, get_ida_domain_version\n"
            "assert callable(register_reference) and callable(unregister_reference)\n"
            "assert callable(get_ida_domain_version)\n"
            "assert callable(reference)\n"
        ),
        (
            "from ida_nexus import *\n"
            "assert callable(get_ida_domain_version)\n"
            "assert callable(reference)\n"
        ),
    ],
)
def test_sibling_exports_preserve_reference_callable(code: str) -> None:
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


def test_wheel_includes_every_console_script_module() -> None:
    project_root = Path(__file__).parents[1]
    with (project_root / "pyproject.toml").open("rb") as file:
        config = tomllib.load(file)

    scripts = config["project"]["scripts"]
    assert scripts == {"ida-nexus": "ida_nexus.cli:main"}

    included = set(config["tool"]["hatch"]["build"]["targets"]["wheel"]["only-include"])
    for script, target in scripts.items():
        module = target.partition(":")[0]
        root_module = module.partition(".")[0]
        assert root_module in included or f"{root_module}.py" in included, (
            f"wheel omits module {module!r} required by console script {script!r}"
        )


def test_removed_public_looking_implementation_modules_are_gone() -> None:
    for module in (
        "ida_nexus_dashboard",
        "ida_nexus_exec",
        "ida_nexus_mcp",
        "ida_nexus.mcp",
        "ida_nexus.cli.dashboard",
        "ida_nexus.cli.logs",
        "ida_nexus.cli.mcp",
        "ida_nexus.client",
        "ida_nexus.database",
        "ida_nexus.http",
        "ida_nexus.registry",
        "ida_nexus.resolver",
        "ida_nexus.runtime",
        "ida_nexus.serialization",
        "ida_nexus.server",
    ):
        assert importlib.util.find_spec(module) is None
