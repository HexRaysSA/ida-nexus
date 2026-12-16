"""User-visible order and compatibility of live and snapshot lookups."""

import json
from importlib import import_module

import pytest

from ida_nexus import (
    _reference_cache,
    reference,
    register_reference,
    unregister_reference,
)

search = import_module("ida_nexus.reference")


@pytest.fixture
def publish():
    names = set()

    def register(name, content, keywords=""):
        names.add(name)
        register_reference(name, content, keywords=keywords)

    yield register
    for name in names:
        unregister_reference(name)


def first_result(query):
    return reference(query).split("\n\n", 3)[-1].splitlines()[0]


@pytest.mark.parametrize(
    "query",
    [
        "emulation",
        "emulator",
        "emulate a function",
        "emulate function at address",
        "emulate a function with arguments",
    ],
)
def test_markdown_title_beats_incidental_terms(publish, query):
    publish("notes.intro", "This package does not provide emulation.")
    publish(
        "sample.guide",
        "---\nname: sample\n---\n\n# Emulating functions\n\n"
        + "Function details. " * 200,
    )
    assert first_result(query) == "sample.guide"
    assert "sample.guide" not in reference("decompile function")


def test_guide_can_win_without_mentioning_alias_in_the_body(publish):
    publish("sample.browser", "Browse the application's assets.", "extract resources")
    assert first_result("extract resources") == "sample.browser"
    assert "extract resources" not in reference("sample.browser")


def test_no_three_document_limit_and_stable_ties(publish):
    for i in reversed(range(6)):
        publish(f"demo.guide{i}", f"Guide {i}", "customtopic")
    text = reference("customtopic")
    assert [line for line in text.splitlines() if line.startswith("demo.")] == [
        f"demo.guide{i}" for i in range(6)
    ]
    publish("demo.guide4", "Guide 4", "customtopic " * 50)
    assert (
        reference("customtopic customtopic").split("\n\n", 2)[-1]
        == text.split("\n\n", 2)[-1]
    )


def test_exact_name_beats_keyword_and_qualified_sibling(publish):
    publish("demo.guide", "Call demo.bind to get started.", "bind")
    publish("demo.bind", "Bindings and lifetime.")
    publish("demo.about", "See the installed API.", "Names get_at")
    publish("sample_package.bind", "Use the client.")
    assert first_result("demo.bind()") == "demo.bind"
    assert first_result("sample-package.bind") == "sample_package.bind"
    assert "ida_domain.names.Names.get_at" in first_result("Names.get_at")


def test_unrelated_guide_does_not_change_api_output(publish):
    queries = ["read bytes at address", "Xrefs.to_ea", "decompile function"]
    baseline = [reference(q) for q in queries]
    for i in range(50):
        publish(f"irrelevant.topic{i}", "Other material. " * (i + 1))
    assert [reference(q) for q in queries] == baseline


def test_explicit_example_request(publish):
    publish("notes.intro", "An incidental mention of xrefs.")
    assert first_result("xrefs example").startswith("Example: analyze_xrefs ")
    assert "Example: analyze_xrefs " in reference("Xrefs.to_ea examples")


def test_partial_match_on_generic_word_does_not_displace_api(publish):
    publish(
        "inspector.memory", "Memory usage of the host Python process.", "memory usage"
    )
    assert first_result("memory usage") == "inspector.memory"
    assert "ida_domain.bytes" in first_result("read memory")


def test_multibyte_output_budget(publish):
    publish("demo.long", "字" * 40000)
    out = reference("demo.long")
    assert "demo.long\n字" in out
    assert "\ufffd" not in out and out.endswith("[Reference truncated]")
    assert len(out.encode()) <= 32 * 1024


def test_snapshot_and_live_order_are_identical(publish, tmp_path):
    publish("sample.guide", "Use the client library.", "emulation unicorn")
    publish("sample.trace", "View recorded events.", "unicorn trace")
    local = search._local_reference()
    snapshot = tmp_path / "snapshot.json"
    snapshot.write_text(
        json.dumps(
            {
                "version": local.version,
                "entries": local.entries.items,
                "packages": local.entries.packages,
                "examples": local.examples.items,
                "documents": local.documents.items,
            }
        ),
        encoding="utf-8",
    )
    cached = _reference_cache._read(snapshot)
    assert first_result("unicorn trace") == "sample.trace"
    for q in (
        "unicorn trace",
        "emulate a function",
        "Xrefs.to_ea",
        "list strings",
        "unmatched_word_123",
    ):
        assert search._search(q, cached) == reference(q)
