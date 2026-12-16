"""Search the installed ida-domain API and this interpreter's plugin documents."""

import argparse
import ast
import importlib.metadata
import importlib.util
import math
import re
import sys
import threading
from collections import Counter
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass
from functools import cache
from itertools import chain, pairwise
from pathlib import Path
from types import ModuleType
from typing import Any

_REFERENCE_SPEC_CACHE: dict[str, Any] | None = None
_SPEC_LOCK = threading.Lock()


def _signature_from_function_node(node: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    def fmt_annotation(annotation: ast.AST | None) -> str:
        return ast.unparse(annotation) if annotation is not None else ""

    def fmt_default(default: ast.AST | None) -> str:
        return f" = {ast.unparse(default)}" if default is not None else ""

    parts: list[str] = []
    posonly = list(node.args.posonlyargs)
    regular = list(node.args.args)
    positional = posonly + regular
    positional_defaults = [None] * (len(positional) - len(node.args.defaults)) + list(
        node.args.defaults
    )

    for index, arg in enumerate(positional):
        part = arg.arg
        annotation = fmt_annotation(arg.annotation)
        if annotation:
            part += f": {annotation}"
        part += fmt_default(positional_defaults[index])
        parts.append(part)
        if posonly and index == len(posonly) - 1:
            parts.append("/")

    if node.args.vararg is not None:
        part = f"*{node.args.vararg.arg}"
        annotation = fmt_annotation(node.args.vararg.annotation)
        if annotation:
            part += f": {annotation}"
        parts.append(part)
    elif node.args.kwonlyargs:
        parts.append("*")

    for arg, default in zip(node.args.kwonlyargs, node.args.kw_defaults):
        part = arg.arg
        annotation = fmt_annotation(arg.annotation)
        if annotation:
            part += f": {annotation}"
        part += fmt_default(default)
        parts.append(part)

    if node.args.kwarg is not None:
        part = f"**{node.args.kwarg.arg}"
        annotation = fmt_annotation(node.args.kwarg.annotation)
        if annotation:
            part += f": {annotation}"
        parts.append(part)

    return_annotation = fmt_annotation(node.returns)
    signature = f"({', '.join(parts)})"
    if return_annotation:
        signature += f" -> {return_annotation}"
    return signature


def _module_name_for(path: Path, package_root: Path) -> str:
    relative = path.relative_to(package_root.parent).with_suffix("")
    return ".".join(relative.parts)


def _relative_path(path: Path, source_root: Path) -> str:
    try:
        return str(path.relative_to(source_root))
    except ValueError:
        return str(path)


def _public_or_private(name: str) -> str:
    return "private" if name.startswith("_") else "public"


def _find_ida_domain_package_path() -> Path:
    spec = importlib.util.find_spec("ida_domain")
    if spec is None or spec.origin is None:
        raise FileNotFoundError("Installed ida-domain package not found")
    return Path(spec.origin).resolve().parent


def _find_ida_domain_examples_path() -> Path | None:
    """Locate the ida-domain examples directory.

    Mirrors ``ida_domain.examples_path()`` without importing the package (an
    import triggers ``_load_dependencies()`` -> ``idapro``/``ida_kernwin``, which
    are unavailable in the MCP server process). Packaged installs ship the
    examples under ``ida_domain/_examples``; editable/source checkouts fall back
    to the repository's top-level ``examples`` directory.
    """
    package_root = _find_ida_domain_package_path()
    packaged_examples = package_root / "_examples"
    if packaged_examples.is_dir():
        return packaged_examples

    checkout_examples = package_root.parent / "examples"
    if checkout_examples.is_dir():
        return checkout_examples

    return None


def get_ida_domain_version() -> str:
    return importlib.metadata.version("ida-domain")


def _build_reference_spec() -> dict[str, Any]:
    if _REFERENCE_SPEC_CACHE is not None:
        return _REFERENCE_SPEC_CACHE

    with _SPEC_LOCK:
        if _REFERENCE_SPEC_CACHE is not None:
            return _REFERENCE_SPEC_CACHE
        return _build_reference_spec_unlocked()


def _domain_modules() -> Iterator[tuple[str, str, ast.Module]]:
    package_root = _find_ida_domain_package_path()
    for path in sorted(package_root.rglob("*.py")):
        if "__pycache__" in path.parts or "_examples" in path.parts:
            continue

        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        yield (
            _module_name_for(path, package_root),
            _relative_path(path, package_root.parent),
            tree,
        )


def _extract_entries(
    modules: Iterable[tuple[str, str, ast.Module]],
) -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    for module_name, filename, tree in modules:
        module_doc = ast.get_docstring(tree) or ""
        entries.append(
            {
                "kind": "module",
                "name": module_name,
                "qualname": module_name,
                "module": module_name,
                "file": filename,
                "line": 1,
                "doc": module_doc,
                "visibility": _public_or_private(module_name.rsplit(".", 1)[-1]),
            }
        )

        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                function_info = {
                    "kind": "function",
                    "module": module_name,
                    "name": node.name,
                    "qualname": f"{module_name}.{node.name}",
                    "signature": _signature_from_function_node(node),
                    "decorators": [ast.unparse(item) for item in node.decorator_list],
                    "file": filename,
                    "line": node.lineno,
                    "doc": ast.get_docstring(node) or "",
                    "visibility": _public_or_private(node.name),
                    "async": isinstance(node, ast.AsyncFunctionDef),
                }
                entries.append(function_info)
                continue

            if isinstance(node, ast.ClassDef):
                class_info: dict[str, Any] = {
                    "kind": "class",
                    "module": module_name,
                    "name": node.name,
                    "qualname": f"{module_name}.{node.name}",
                    "bases": [ast.unparse(base) for base in node.bases],
                    "file": filename,
                    "line": node.lineno,
                    "doc": ast.get_docstring(node) or "",
                    "visibility": _public_or_private(node.name),
                }
                entries.append(class_info)

                for child in node.body:
                    if not isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        continue
                    method_info = {
                        "kind": "method",
                        "module": module_name,
                        "class": node.name,
                        "name": child.name,
                        "qualname": f"{module_name}.{node.name}.{child.name}",
                        "signature": _signature_from_function_node(child),
                        "decorators": [
                            ast.unparse(item) for item in child.decorator_list
                        ],
                        "file": filename,
                        "line": child.lineno,
                        "doc": ast.get_docstring(child) or "",
                        "visibility": _public_or_private(child.name),
                        "async": isinstance(child, ast.AsyncFunctionDef),
                    }
                    entries.append(method_info)

    return entries


def _api_item(entry: dict[str, Any]) -> dict[str, str]:
    return {
        "name": entry["qualname"],
        "doc": entry["doc"],
        "content": _format_reference_entry(entry),
    }


def _build_reference_spec_unlocked() -> dict[str, Any]:
    global _REFERENCE_SPEC_CACHE
    entries = _extract_entries(_domain_modules())
    examples: list[dict[str, Any]] = []
    examples_root = _find_ida_domain_examples_path()
    if examples_root is not None:
        for path in sorted(examples_root.rglob("*.py")):
            if "__pycache__" in path.parts:
                continue
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            doc = ast.get_docstring(tree) or ""
            relative = path.relative_to(examples_root)
            examples.append(
                {
                    "path": relative.as_posix(),
                    "name": relative.with_suffix("").as_posix(),
                    "doc": doc,
                    "content": source,
                }
            )

    _REFERENCE_SPEC_CACHE = {
        "version": get_ida_domain_version(),
        "entries": entries,
        "examples": examples,
        "public": [
            _api_item(entry)
            for entry in entries
            if entry["visibility"] == "public"
            and "._docs." not in entry["qualname"]
            and "._examples." not in entry["qualname"]
        ],
        "example_index": _GuideIndex(examples),
    }
    return _REFERENCE_SPEC_CACHE


def _reference_tokens(query: str) -> list[str]:
    tokens = re.findall(r"[a-z0-9_]+", query.casefold())
    stopwords = {
        "a",
        "an",
        "and",
        "do",
        "for",
        "from",
        "how",
        "i",
        "ida",
        "in",
        "of",
        "the",
        "to",
        "with",
    }
    return [token for token in tokens if token not in stopwords]


# Ranking policy is local to the searcher, not part of the snapshot or RPC.
_BM25_K1 = 1.2
_BM25_B = 0.75
_API_NAME_WEIGHT = 2.0
_TOPIC_BOOST = 2.0
_LEADING_PHRASE_BOOST = 2.0
_MIN_RELATIVE_SCORE = 1 / 3
_MAX_RESULTS = 20
_MAX_RESULT_BYTES = 32 * 1024
_MAX_DISPLAY_QUERY = 1024


def _idf(count: int, frequency: int) -> float:
    return math.log1p((count - frequency + 0.5) / (frequency + 0.5))


def _length_norm(length: int, average: float) -> float:
    return _BM25_K1 * (1 - _BM25_B + _BM25_B * length / average)


def _bm25_score(
    terms: set[str], frequency: Counter[str], weights: dict[str, float], norm: float
) -> float:
    return math.fsum(
        weights[t] * count * (_BM25_K1 + 1) / (count + norm)
        for t in terms
        if (count := frequency[t])
    )


@dataclass
class _BM25Field:
    """Cached BM25 statistics for one API field."""

    frequencies: list[Counter[str]]
    length_norms: list[float]
    idf: dict[str, float]
    average_length: float

    @classmethod
    def build(cls, texts: Sequence[str], baseline: int | None = None) -> "_BM25Field":
        frequencies = [Counter(_reference_tokens(text)) for text in texts]
        document_frequency: Counter[str] = Counter()
        # Package symbols use the same weights and length scale as ida-domain,
        # but never contribute to its corpus statistics.
        count = len(texts) if baseline is None else baseline
        for frequency in frequencies[:count]:
            document_frequency.update(frequency.keys())
        for frequency in frequencies[count:]:
            for term in frequency:
                document_frequency.setdefault(term, 1)
        lengths = [frequency.total() for frequency in frequencies]
        average_length = (sum(lengths[:count]) / count if count else 0) or 1.0
        return cls(
            frequencies=frequencies,
            average_length=average_length,
            length_norms=[_length_norm(length, average_length) for length in lengths],
            idf={
                term: _idf(max(1, count), n) for term, n in document_frequency.items()
            },
        )

    def score(self, document: int, terms: set[str]) -> float:
        return _bm25_score(
            terms, self.frequencies[document], self.idf, self.length_norms[document]
        )


@dataclass
class _ReferenceIndex:
    items: list[dict[str, Any]]
    packages: list[dict[str, Any]]
    topics: dict[int, set[str]]
    names: _BM25Field
    docs: _BM25Field

    @classmethod
    def build(
        cls, items: list[dict[str, Any]], packages: list[dict[str, Any]] | None = None
    ) -> "_ReferenceIndex":
        packages = packages or []
        combined = items + packages
        return cls(
            items=items,
            packages=packages,
            topics={
                i: _topic_terms(item["keywords"])
                for i, item in enumerate(packages, len(items))
                if item["keywords"]
            },
            names=_BM25Field.build([item["name"] for item in combined], len(items)),
            docs=_BM25Field.build(
                [item.get("doc", "") for item in combined], len(items)
            ),
        )

    @property
    def rare_term(self) -> float:
        # IDF of a term occurring once. Also works with a plugin-only snapshot.
        return _idf(max(1, len(self.items)), 1)

    def weight(self, term: str) -> float:
        ceiling = self.rare_term
        return min(self.names.idf.get(term, ceiling), self.docs.idf.get(term, ceiling))

    def search(
        self, query: str, *, exact: str = ""
    ) -> list[tuple[float, dict[str, Any]]]:
        terms = set(_reference_tokens(query))
        raw = re.findall(r"[a-z0-9_]+", query.casefold())
        # Preserve 'to' vs 'from' before stopword filtering.
        pairs = set(pairwise(raw))
        matches = []
        for index, item in enumerate(chain(self.items, self.packages)):
            score = _API_NAME_WEIGHT * self.names.score(index, terms) + self.docs.score(
                index, terms
            )
            if index in self.topics and (matched := terms & self.topics[index]):
                score += _TOPIC_BOOST * max(map(self.weight, matched))
            if score > 0 or (exact and item["name"].casefold() == exact):
                # Match common task verbs only on the requested class, not on
                # every docstring mentioning a list or another kind of object.
                owner, _, method = item["name"].casefold().rpartition(".")
                subject = owner.rsplit(".", 1)[-1]
                if subject in terms and (
                    (
                        (method == "get_all" or method.startswith("get_all_"))
                        and terms & {"list", "enumerate"}
                    )
                    or (method == "create" and "add" in terms)
                    or (
                        method in {"to_ea", "from_ea"}
                        and (subject, method[:-3]) in pairs
                    )
                ):
                    score += self.rare_term
                matches.append((score, item))
        return matches


def _topic_terms(text: str) -> set[str]:
    """Expand a few regular English forms in titles and aliases, never API symbols."""
    terms = set(_reference_tokens(text))
    for term in tuple(terms):
        # translate / translating / translation / translator, etc. Do not
        # match arbitrary prefixes or split snake_case identifiers.
        match = re.fullmatch(r"([a-z]{2,}at)(?:es?|ed|ing|ions?|ors?)", term)
        if match:
            terms.update(
                match[1] + ending
                for ending in ("e", "es", "ed", "ing", "ion", "ions", "or", "ors")
            )
        elif term.isalpha() and len(term) > 5 and term.endswith("e"):
            terms.add(term[:-1] + "ing")
    return terms


class _Guide:
    """One example or registered Markdown document, indexed once per revision."""

    def __init__(self, item: dict[str, Any]) -> None:
        self.item = item
        name = item["name"]
        namespace, _, leaf = name.replace("/", ".").rpartition(".")
        self.head = _topic_terms(leaf)
        if "path" in item:
            # Index the example docstring, not every identifier in its source.
            self.topic = set(leaf.casefold().split("_"))
            text = item["doc"]
        else:
            self.topic = set()
            text = item["content"]
            self.head.update(_topic_terms(item["keywords"]))
            # The first Markdown heading may follow front matter. Do not treat
            # arbitrary comments in later code blocks as document titles.
            title = re.match(
                r"\s*(?:---\r?\n.*?\r?\n---\s+)?#[ \t]+([^\n]+)", text, re.DOTALL
            )
            if title:
                self.head.update(_topic_terms(title[1]))
        self.words = _reference_tokens(text)
        self.body = Counter(self.words)
        self.body.update(_reference_tokens(namespace))
        self.length = self.body.total()

    def score(
        self, query: list[str], weights: dict[str, float], api: _ReferenceIndex
    ) -> float:
        head = self.head.intersection(weights)
        body = self.body.keys() & weights.keys()
        if self.topic and ("example" in weights or "examples" in weights):
            # "Xrefs.to_ea examples" also asks for the analyze_xrefs example,
            # even if its docstring uses the singular "example".
            topic = self.topic.intersection(weights) - {"example", "examples"}
            if topic:
                head.update(topic)
                body.update({"example", "examples"}.intersection(weights))
        if head:
            # An explicit alias should survive a long guide. Count each term
            # once per field and reward the strongest signal in proportion to
            # query coverage, not the number of aliases an author supplied.
            matched = head | body
            coverage = math.sqrt(len(matched) / len(weights))
            strongest = max(weights[t] for t in head)
            score = (
                math.fsum(weights[t] for t in matched)
                + math.fsum(weights[t] for t in head)
                + _TOPIC_BOOST * strongest * coverage
            )
            # One generic word in a longer task (e.g. "memory" in "read
            # memory") is weak evidence. Keep distinctive aliases at full weight.
            if len(matched) == 1 and len(query) > 1:
                score *= (strongest / api.rare_term) ** 2
            return score
        if not body:
            return 0.0
        # Incidental prose matches get ordinary BM25 length normalization.
        # Broad multi-task queries should not promote a catalog of examples.
        norm = _length_norm(self.length, api.docs.average_length)
        score = _bm25_score(body, self.body, weights, norm)
        if len(query) > 1 and self.words[: len(query)] == query:
            score *= _LEADING_PHRASE_BOOST
        return score / math.sqrt(len(query))


class _GuideIndex:
    def __init__(self, items: list[dict[str, Any]]) -> None:
        self.items = items
        self.guides = [_Guide(item) for item in items]


def _format_reference_entry(entry: dict[str, Any]) -> str:
    decorators = entry.get("decorators", [])
    prefix = "".join(f"@{decorator}\n" for decorator in decorators)
    signature = entry.get("signature", "")
    heading = f"{entry['kind']} {entry['qualname']}{signature}"
    doc = str(entry.get("doc", "")).strip()
    location = f"{entry['file']}:{entry['line']}"
    return f"{prefix}{heading}\n{doc}\nSource: {location}".strip()


_documents: dict[str, dict[str, str]] = {}
_document_lock = threading.Lock()
_document_index: _GuideIndex | None = None
_ida_domain_enabled = True


def set_ida_domain_reference_enabled(enabled: bool) -> None:
    """Show or hide ida-domain entries and examples in this interpreter's reference.

    This does not change exception hints, installed packages or registered guides.
    """
    global _ida_domain_enabled
    if not isinstance(enabled, bool):
        raise TypeError("enabled must be a bool")
    with _document_lock:
        _ida_domain_enabled = enabled


def register_reference(name: str, content: str, *, keywords: str = "") -> None:
    """Publish or replace a named Markdown document in this Python process.

    Use a package-qualified name. Both the name and content are searchable;
    keywords are strong search aliases, not displayed to the caller. Include
    the task's common spellings, e.g. "emulate emulation emulator".
    """
    global _document_index
    if not all(isinstance(s, str) for s in (name, content, keywords)):
        raise TypeError("reference name, content and keywords must be strings")
    if not name.strip() or not content.strip():
        raise ValueError("reference name and content must not be empty")
    item = {"name": name, "content": content, "keywords": keywords}
    with _document_lock:
        _documents[name] = item
        _document_index = None


def unregister_reference(name: str) -> None:
    """Remove a document from this process, if present."""
    global _document_index
    with _document_lock:
        if _documents.pop(name, None) is not None:
            _document_index = None


@dataclass(frozen=True)
class _Reference:
    version: str | None
    entries: _ReferenceIndex
    examples: _GuideIndex
    documents: _GuideIndex

    def ranked(self, query: str) -> list[tuple[str, dict[str, Any]]]:
        # Calibrate all sources against the same fixed API corpus. Registering
        # an unrelated package must not change the score of any existing hit.
        api = self.entries
        words = list(dict.fromkeys(_reference_tokens(query)))
        weights = {t: api.weight(t) for t in words}
        target = query.casefold().removesuffix("()")
        # Allow a distribution name in a direct lookup of its Python module.
        module = target.replace("-", "_")
        hits = [
            (score, "API entries", item)
            for score, item in api.search(query, exact=module)
        ]
        for label, index in (
            ("Examples", self.examples),
            ("Additional references", self.documents),
        ):
            for guide in index.guides:
                score = guide.score(words, weights, api)
                if score or guide.item["name"].casefold() in (target, module):
                    hits.append((score, label, guide.item))

        def priority(name: str) -> int:
            name = name.casefold()
            if name == target:
                return 0
            if name == module or ("." in target and name.endswith("." + target)):
                return 1
            return 2

        # Don't pad a strong result with weak partial matches. Retain direct
        # lookups, including a class's namesake example (Xrefs.to_ea → xrefs).
        floor = max((score for score, _, _ in hits), default=0) * _MIN_RELATIVE_SCORE
        hits.sort(key=lambda h: (priority(h[2]["name"]), -h[0], h[2]["name"]))
        return [
            (label, item)
            for score, label, item in hits
            if score >= floor
            or priority(item["name"]) < 2
            or (label == "Examples" and item["name"].casefold() in weights)
        ][:_MAX_RESULTS]


def _registered_index() -> tuple[bool, _GuideIndex]:
    # Published indexes are never mutated, so searches can run outside the lock.
    global _document_index
    with _document_lock:
        if _document_index is None:
            _document_index = _GuideIndex(list(_documents.values()))
        return _ida_domain_enabled, _document_index


@cache
def _installed_entries() -> list[dict[str, Any]]:
    from ._reference_packages import discover

    return discover()


_NO_DOMAIN: dict[str, Any] = {
    "version": None,
    "public": [],
    "example_index": _GuideIndex([]),
}


def _local_reference(*, plugins: bool = True) -> _Reference:
    enabled, documents = _registered_index() if plugins else (True, _GuideIndex([]))
    spec = _build_reference_spec() if enabled else _NO_DOMAIN
    # Only inspect installed distributions in an IDA interpreter (including
    # idalib), never in a standalone Python client or the adapter fallback.
    discover = plugins and "ida_kernwin" in sys.modules
    key = "installed_index" if discover else "entry_index"
    with _SPEC_LOCK:
        if key not in spec:
            packages = _installed_entries() if discover else []
            spec[key] = _ReferenceIndex.build(spec["public"], packages)
    return _Reference(spec["version"], spec[key], spec["example_index"], documents)


def reference(query: str) -> str:
    """Search the enabled API sources and guides in this interpreter."""
    if not query.strip():
        raise ValueError("reference query must not be empty")
    return _search(query.strip(), _local_reference())


def _search(query: str, index: _Reference) -> str:
    hits = index.ranked(query)
    display = (
        query if len(query) <= _MAX_DISPLAY_QUERY else query[:_MAX_DISPLAY_QUERY] + "…"
    )
    title = (
        f"IDA Domain API reference {index.version}"
        if index.version
        else "IDA Python reference"
    )
    output = f"{title}\n\nQuery: {display}"
    if not hits:
        return output + (
            "\n\nNo matching public API entries, examples or plugin documents were found. "
            "Try a class, method, or concept such as functions, strings, imports, or xrefs."
        )

    # Share a single budget, keeping whole documents whenever possible.
    remaining = _MAX_RESULT_BYTES - len(output.encode())
    previous = None
    for label, item in hits:
        separator = "\n\n---\n\n" if previous == label else f"\n\n{label}:\n\n"
        content = item["content"]
        if label == "Examples":
            content = (
                f"Example: {item['name']} ({item['path']})\n"
                f"```python\n{content.rstrip()}\n```"
            )
        elif label == "Additional references":
            content = f"{item['name']}\n{content.strip()}"
        block = separator + content
        encoded = block.encode()
        if len(encoded) > remaining:
            if previous is None:
                marker = "\n\n[Reference truncated]"
                output += (
                    encoded[: remaining - len(marker)].decode(errors="ignore") + marker
                )
            break
        output += block
        remaining -= len(encoded)
        previous = label
    return output


def cli(argv: Sequence[str] | None = None) -> int:
    from ._reference_cache import default_reference, refresh_reference
    from .errors import NexusError

    parser = argparse.ArgumentParser(
        prog="ida-nexus reference",
        description="Search the IDA Python API and plugin documentation.",
    )
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--database", help="Query this already open database instead.")
    source.add_argument(
        "--refresh",
        action="store_true",
        help="Refresh the default reference with idat.",
    )
    parser.add_argument(
        "query", nargs="*", help="Class, method, or concept to look up."
    )
    args = parser.parse_args(argv)
    query = " ".join(args.query).strip()
    if not query and not args.refresh:
        parser.error("a reference query is required")
    try:
        if args.database is not None:
            from .handle import DatabaseHandle
            from .options import DatabaseOpenOptions

            options = DatabaseOpenOptions(spawn=False, lease=False)
            with DatabaseHandle.open(args.database, options=options) as handle:
                print(handle.reference(query))
        elif args.refresh:
            index = refresh_reference()
            if query:
                print(_search(query, index))
        else:
            print(default_reference(query))
    except (NexusError, OSError, ValueError) as exc:
        parser.exit(1, f"{parser.prog}: {exc}\n")
    return 0


# Importing this submodule first binds it to ida_nexus.reference before the
# package's lazy function export runs. Keep ida_nexus.reference(query) valid.
class _ReferenceModule(ModuleType):
    def __call__(self, query: str) -> str:
        return reference(query)


sys.modules[__name__].__class__ = _ReferenceModule
