"""Installed reference contributions must be readable without importing providers."""

import importlib
import runpy
import sys
import types

import pytest

from ida_nexus import (
    _reference_cache as cache,
)
from ida_nexus import (
    reference,
    register_reference,
    set_ida_domain_reference_enabled,
    unregister_reference,
)

search = importlib.import_module("ida_nexus.reference")


@pytest.fixture
def provider(tmp_path, monkeypatch):
    info = tmp_path / "sample_tools-1.0.dist-info"
    info.mkdir()
    (info / "METADATA").write_text(
        "Name: sample-tools\nVersion: 1.0\nKeywords: triangulation\n"
    )
    (info / "entry_points.txt").write_text(
        "[ida_nexus.reference]\n"
        "missing = not_a_real_reference_package\n"
        "invalid = sample_tools:callback\n"
        "geometry = sample_tools.api\n"
        "single = sample_tools.extra\n"
    )
    files = {
        "__init__.py": "raise RuntimeError('must not import parent')",
        "sibling.py": "def unselected(): pass",
        "extra.py": 'def outside(): """Standalone probe."""',
        "api/__init__.py": '''"""Geometry tools."""
from ._impl import Internal as Shape, hidden
__all__ = ["Shape", "area"]
def area(n: int = 1) -> float: pass
raise RuntimeError('must not import package')
''',
        "api/_impl.py": '''class Internal:
    @staticmethod
    def draw(n: int = 3) -> str:
        """Draw a samplepolygon."""
    def _private(self): pass
def hidden(): pass
''',
        "api/nested/tools.py": "async def points(): pass",
        "api/broken.py": "def (",
    }
    for name, source in files.items():
        path = tmp_path / "sample_tools" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.setitem(sys.modules, "ida_kernwin", types.ModuleType("ida_kernwin"))
    monkeypatch.setattr(search, "_REFERENCE_SPEC_CACHE", None)
    monkeypatch.setattr(
        search,
        "_NO_DOMAIN",
        {"version": None, "public": [], "example_index": search._GuideIndex([])},
    )
    search._installed_entries.cache_clear()
    yield info, files
    search._installed_entries.cache_clear()


@pytest.mark.parametrize("editable", [False, True])
def test_discover_sources_without_importing_parents(provider, editable, caplog):
    info, files = provider
    if not editable:
        (info / "RECORD").write_text(
            "".join(f"sample_tools/{name},,\n" for name in files)
        )
        (info.parent / "sample_tools/api/unowned.py").write_text(
            "def unrelated(): pass"
        )
    output = reference("samplepolygon")
    assert (
        "@staticmethod\nmethod sample_tools.api.Shape.draw(n: int = 3) -> str" in output
    )
    assert "Source: sample_tools/api/_impl.py:3" in output
    assert "module sample_tools.api\nGeometry tools." in reference("triangulate")
    assert "function sample_tools.extra.outside()" in reference(
        "sample-tools.extra.outside"
    )
    assert "sample_tools" not in sys.modules and "sample_tools.api" not in sys.modules
    assert "not_a_real_reference_package" in caplog.text and "broken.py" in caplog.text
    entries = search._local_reference().entries
    assert {
        item["name"]
        for item in entries.packages
        if item["name"].startswith("sample_tools.")
    } == {
        "sample_tools.api",
        "sample_tools.api.Shape",
        "sample_tools.api.Shape.draw",
        "sample_tools.api.area",
        "sample_tools.api.nested.tools.points",
        "sample_tools.extra",
        "sample_tools.extra.outside",
    }
    builtin = search._local_reference(plugins=False).entries
    assert builtin.search("list functions") == entries.search("list functions")
    assert not any(
        e["qualname"].startswith("sample_tools.")
        for e in search._build_reference_spec()["entries"]
    )


def test_no_adapter_discovery(provider, monkeypatch):
    monkeypatch.delitem(sys.modules, "ida_kernwin")
    monkeypatch.setenv("IDA_NEXUS_IDALIB_ONLY", "1")
    assert "sample_tools" not in reference("samplepolygon")
    assert "sample_tools" not in cache.default_reference("samplepolygon")
    assert search._installed_entries.cache_info().misses == 0


def test_replace_domain_docs_without_removing_package_symbols(
    provider, tmp_path, monkeypatch
):
    initial = reference("Xrefs.to_ea examples")
    assert "ida_domain.xrefs.Xrefs.to_ea" in initial and "Example:" in initial
    try:
        register_reference(
            "alternate.help", "Use alternate_lookup()", keywords="Xrefs.to_ea"
        )
        set_ida_domain_reference_enabled(False)
        output = reference("Xrefs.to_ea examples")
        assert "alternate_lookup" in output and "Example:" not in output
        assert "ida_domain" not in output and "IDA Domain" not in output
        assert "sample_tools.api.Shape.draw" in reference("samplepolygon")
        assert search._installed_entries.cache_info().misses == 1

        path = tmp_path / "snapshot.json"
        monkeypatch.setitem(
            sys.modules, "idc", types.SimpleNamespace(ARGV=["", str(path)])
        )
        monkeypatch.setitem(
            sys.modules, "ida_pro", types.SimpleNamespace(qexit=sys.exit)
        )
        monkeypatch.setitem(sys.modules, "ida_loader", types.SimpleNamespace())
        with pytest.raises(SystemExit) as exc:
            runpy.run_path(str(cache._BOOTSTRAP))
        assert exc.value.code == 0
        cached = cache._read(path)
        assert not cached.entries.items and not cached.examples.items
        for query in ("Xrefs.to_ea examples", "samplepolygon", "triangulate"):
            assert search._search(query, cached) == reference(query)
    finally:
        unregister_reference("alternate.help")
        set_ida_domain_reference_enabled(True)
    assert reference("Xrefs.to_ea examples") == initial
