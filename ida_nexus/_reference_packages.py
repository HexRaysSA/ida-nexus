"""Read opt-in Python API sources without importing the packages or their parents."""

import ast
import logging
from collections.abc import Iterator
from importlib import metadata, util
from pathlib import Path
from typing import Any

from .reference import _api_item, _extract_entries

_log = logging.getLogger(__name__)


def _sources(entry: metadata.EntryPoint) -> Iterator[tuple[str, Path]]:
    # Use the distribution's own files, especially for shared namespaces.
    root = Path(*entry.value.split("."))
    found = False
    if entry.dist is not None:
        for file in entry.dist.files or ():
            path = Path(file)
            if (
                ".." not in path.parts
                and path.suffix == ".py"
                and (path == root.with_suffix(".py") or root in path.parents)
            ):
                found = True
                yield path.as_posix(), Path(file.locate())
    if found:
        return

    # Editable installs often only record a .pth file. Looking up the dotted
    # target with find_spec would import its parents, so resolve only the top.
    spec = util.find_spec(root.parts[0])
    if spec is not None:
        if (
            spec.submodule_search_locations is None
            and spec.origin
            and len(root.parts) == 1
        ):
            path = Path(spec.origin)
            if path.suffix == ".py":
                yield path.name, path
                return
        for location in spec.submodule_search_locations or ():
            base = Path(location).parent
            package = base / root
            if package.is_dir():
                for path in sorted(package.rglob("*.py")):
                    yield path.relative_to(base).as_posix(), path
                return
            if package.with_suffix(".py").is_file():
                yield root.with_suffix(".py").as_posix(), package.with_suffix(".py")
                return
    raise FileNotFoundError(f"no Python sources for {entry.value}")


def _exports(tree: ast.Module) -> set[str] | None:
    for node in tree.body:
        if not isinstance(node, (ast.Assign, ast.AnnAssign)):
            continue
        targets = node.targets if isinstance(node, ast.Assign) else [node.target]
        if not any(isinstance(t, ast.Name) and t.id == "__all__" for t in targets):
            continue
        if isinstance(node.value, (ast.List, ast.Tuple, ast.Set)):
            names = [
                e.value
                for e in node.value.elts
                if isinstance(e, ast.Constant) and isinstance(e.value, str)
            ]
            if len(names) == len(node.value.elts):
                return set(names)
    return None


def _public_api(entry: metadata.EntryPoint) -> Iterator[dict[str, str]]:
    root = entry.value
    if not all(part.isidentifier() for part in root.split(".")):
        raise ValueError("expected a dotted Python package or module, not a callable")
    root_depth = len(root.split("."))
    keywords = entry.dist.metadata.get("Keywords", "") if entry.dist else ""
    definitions: dict[str, list[dict[str, Any]]] = {}
    aliases: dict[str, str] = {}
    public: set[str] = set()
    for filename, path in _sources(entry):
        parts = Path(filename).with_suffix("").parts
        if not all(part.isidentifier() for part in parts):
            continue
        init = parts[-1] == "__init__"
        if init:
            parts = parts[:-1]
        module = ".".join(parts)
        package = module if init else module.rpartition(".")[0]
        visible = not any(p.startswith("_") for p in parts[root_depth:])
        try:
            tree = ast.parse(path.read_bytes(), filename=filename)
            entries = _extract_entries([(module, filename, tree)])
        except (OSError, SyntaxError, ValueError, RecursionError) as exc:
            _log.warning("Skipping reference source %s: %s", filename, exc)
            continue
        exports = _exports(tree)
        if visible and exports is not None:
            public.update(f"{module}.{name}" for name in exports)
        implicit = visible and exports is None
        if visible and (entries[0]["doc"] or module == root):
            yield {
                **_api_item(entries[0]),
                "keywords": keywords if module == root else "",
            }
        for item in entries[1:]:
            if item["kind"] == "method" and item["visibility"] == "private":
                continue
            name = item.get("class", item["name"])
            key = f"{module}.{name}"
            definitions.setdefault(key, []).append(item)
            if implicit and not name.startswith("_"):
                public.add(key)
        for node in tree.body:
            if not isinstance(node, ast.ImportFrom) or not node.module:
                continue
            if node.level > len(package.split(".")) or (node.level and not package):
                continue
            source = util.resolve_name("." * node.level + node.module, package)
            for alias in node.names:
                name = alias.asname or alias.name
                key = f"{module}.{name}"
                aliases[key] = f"{source}.{alias.name}"
                if implicit and init and not name.startswith("_"):
                    public.add(key)

    # Only resolve explicit imports within the selected source tree. Classes
    # carry their public methods to the exported name, retaining source lines.
    for name in sorted(public):
        target = name
        seen = set()
        while target in aliases and target not in seen:
            seen.add(target)
            target = aliases[target]
        for item in definitions.get(target, []):
            qualname = name + item["qualname"][len(target) :]
            symbol = _api_item({**item, "qualname": qualname})
            yield {**symbol, "keywords": ""}


def discover() -> list[dict[str, Any]]:
    items = {}
    try:
        providers = metadata.entry_points(group="ida_nexus.reference")
    except Exception as exc:  # noqa: BLE001 -- invalid environment metadata
        _log.warning("Could not enumerate reference entry points: %s", exc)
        return []
    for entry in providers:
        try:
            for item in _public_api(entry):
                items[item["name"]] = item
        except Exception as exc:  # noqa: BLE001 -- one provider must not break reference
            _log.warning("Skipping reference entry point %s: %s", entry, exc)
    return list(items.values())
