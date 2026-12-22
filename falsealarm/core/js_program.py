"""
Reads the HTTP requests out of a web app's JavaScript.

Production code rarely says ``fetch("/api/users")``. It says ``t.list(e)``, where
``list`` lives in another file, calls ``this.request("GET", "/users", e)``, which
calls ``fetch(this.base + path)``. So the files are parsed into syntax trees and
read together: names are resolved through scopes, imports, objects and classes,
and a function that passes its arguments on to a request is followed back to
everything that calls it.

Nothing is executed. Whatever is only known at runtime becomes a hole
(``{param}`` in the final URL).
"""

from __future__ import annotations

import re
import time
from bisect import bisect_right
from collections import defaultdict
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import tree_sitter_javascript
from tree_sitter import Language, Node, Parser, Query, QueryCursor

_LANGUAGE = Language(tree_sitter_javascript.language())
_QUERY = Query(_LANGUAGE, """
(statement_block) @scope
(function_declaration) @scope @function
(generator_function_declaration) @scope @function
(function_expression) @scope @function
(generator_function) @scope @function
(arrow_function) @scope @function
(method_definition) @scope @function
(for_statement) @scope
(for_in_statement) @scope
(class_declaration) @class
(class) @class
(variable_declaration (variable_declarator) @var)
(lexical_declaration (variable_declarator) @let)
(import_statement) @import
(export_statement) @export
(assignment_expression left: (identifier)) @assign
(assignment_expression left: (member_expression)) @member_assign
(call_expression) @call
(new_expression) @new
(return_statement) @return
(pair key: (property_identifier) value: (string)) @constant
(pair value: (identifier)) @kept
(object (shorthand_property_identifier) @kept)
(pair key: (number) value: [(function_expression) (arrow_function)]) @module
(pair key: (string) value: [(function_expression) (arrow_function)]) @module
(object (method_definition name: [(number) (string)]) @module)
((object (pair key: (property_identifier) @_k)) @url (#eq? @_k "url"))
((object (shorthand_property_identifier) @_k) @url (#eq? @_k "url"))
(array (number) . [(function_expression) (arrow_function)] @turbo)
""")
_FUNCTIONS = {"function_declaration", "generator_function_declaration", "generator_function", "function_expression", "arrow_function",
              "method_definition"}
VERBS = {"get", "post", "put", "patch", "delete", "head"}
_WRITES = {"post", "put", "patch"}
_FETCH = {"fetch", "$fetch", "ofetch"}
_SAME = {"encodeURIComponent", "encodeURI", "String", "unref", "toValue", "toRaw", "unwrap", "structuredClone"}
_KEEP = {"toString", "trim", "valueOf", "toLowerCase", "replaceAll", "normalize", "slice"}
_HOOKS = {"useCallback", "useEvent", "useEffectEvent", "useRef", "ref", "shallowRef", "reactive", "readonly", "markRaw",
          "memo", "memoize", "debounce", "throttle", "cache", "once", "freeze", "action", "bound"}
_MAX_WORK = 3000
_MAX_DEPTH = 40


# --------------------------------------------------------------------------- #
# Values
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class Hole:
    """Unknown until runtime; *name* is what the code calls it, if that survived minification."""
    name: str = ""


@dataclass(frozen=True)
class Sym:
    """A parameter of a function whose caller is not chosen yet."""
    function: tuple
    index: int
    name: str = ""


@dataclass(frozen=True)
class Text:
    """A string: literal pieces, holes and parameters."""
    parts: tuple

    @property
    def literal(self) -> str | None:
        return "".join(self.parts) if all(isinstance(p, str) for p in self.parts) else None


@dataclass(frozen=True)
class Choice:
    options: tuple


@dataclass
class Obj:
    """An object literal, read on demand."""
    file: "File"
    node: Node
    env: "Env | None"


@dataclass
class Record:
    """An object put together from known values."""
    values: dict[str, Any] = field(default_factory=dict)
    kind: str = ""  # "form" for FormData
    rest: list = field(default_factory=list)  # objects merged into this one, last wins


@dataclass
class Arr:
    items: list


@dataclass
class Fn:
    file: "File"
    node: Node
    env: "Env | None"
    this: Any = None

    @property
    def key(self) -> tuple:
        return self.file.index, self.node.id


@dataclass
class Instance:
    file: "File"
    node: Node             # the class
    env: "Env | None"      # binds the constructor


@dataclass
class ClassValue:
    file: "File"
    node: Node
    env: "Env | None"


@dataclass(frozen=True)
class Client:
    """axios.create({baseURL}) and relatives."""
    base: Any


@dataclass(frozen=True)
class Namespace:
    """Everything a module exports."""
    module: Any


@dataclass
class Ref:
    """Vue's computed(() => x) and ref(x), or a store's setup function: read with ``.value`` or a call."""
    content: Any           # a function or a value
    store: bool = False


HOLE = Hole()
ORIGIN = Hole("location.origin")
HOST = Hole("location.host")


@dataclass
class Env:
    """The call that supplies a function's parameters."""
    function: tuple
    file: "File"
    args: list
    site: "Env | None"     # where the arguments are evaluated
    parent: "Env | None"

    def find(self, function: tuple) -> "Env | None":
        env: Env | None = self
        while env is not None:
            if env.function == function:
                return env
            env = env.parent
        return None


@dataclass
class Request:
    method: str
    url: Text
    file: str
    body: dict[str, Any] = field(default_factory=dict)   # name -> literal value or None
    query: dict[str, Any] = field(default_factory=dict)
    form: bool = False
    client: bool = False   # sent through a known API client
    based: bool = False    # the client's base URL is part of url


def text(*parts: Any) -> Any:
    """Concatenate values into a Text (or a Choice of Texts)."""
    results: list[list] = [[]]
    for part in parts:
        options = part.options if isinstance(part, Choice) else (part,)
        new = []
        for option in options:
            pieces = option.parts if isinstance(option, Text) else (option,) if isinstance(option, (str, Hole, Sym)) \
                else (HOLE,)
            new += [r + list(pieces) for r in results]
        results = new[:4]
    made = []
    for pieces in results:
        joined: list = []
        for p in pieces:
            if isinstance(p, str) and joined and isinstance(joined[-1], str):
                joined[-1] += p
            elif p != "":
                joined.append(p)
        made.append(Text(tuple(joined)))
    return made[0] if len(made) == 1 else Choice(tuple(dict.fromkeys(made)))


# --------------------------------------------------------------------------- #
# One file
# --------------------------------------------------------------------------- #

class File:
    def __init__(self, index: int, url: str, code: str, parser: Parser):
        self.index, self.url = index, url
        self.source = code.encode("utf-8", "replace")
        self.tree = parser.parse(self.source)
        self.root = self.tree.root_node
        found = QueryCursor(_QUERY).captures(self.root)
        self.calls: dict[str, list[Node]] = defaultdict(list)
        self.found = found

        functions = {n.id for n in found.get("function", ())}
        scopes = sorted({n.id: n for n in found.get("scope", ())}.values(), key=lambda n: (n.start_byte, -n.end_byte))
        self.starts = [n.start_byte for n in scopes]
        self.ends = [n.end_byte for n in scopes]
        self.scopes = scopes
        self.parents: list[int] = []
        self.is_function = [n.id in functions for n in scopes]
        stack: list[int] = []
        for i, start in enumerate(self.starts):
            while stack and self.ends[stack[-1]] <= start:
                stack.pop()
            self.parents.append(stack[-1] if stack else -1)
            stack.append(i)

        # scope index -> name -> [(position, kind, node)]; -1 is the file itself
        self.names: dict[int, dict[str, list[tuple]]] = defaultdict(lambda: defaultdict(list))
        self.params_read: set[int] = set()
        for kind in ("let", "var"):
            for node in found.get(kind, ()):
                scope = self.scope_at(node.start_byte)
                if kind == "var":
                    scope = self.function_scope(scope)
                self._declare(scope, node.child_by_field_name("name"), node.child_by_field_name("value"), node.start_byte)
        for node in found.get("function", ()):
            if node.type.endswith("declaration"):
                name = self.text(node.child_by_field_name("name"))
                outer = self.parents[self._scope_index(node)]
                self.names[outer][name].append((node.start_byte, "value", node))
        for node in found.get("class", ()):
            name = node.child_by_field_name("name")
            if name is not None and node.type == "class_declaration":
                self.names[self.scope_at(node.start_byte)][self.text(name)].append((node.start_byte, "value", node))
        for node in found.get("assign", ()):
            name = self.text(node.child_by_field_name("left"))
            right = node.child_by_field_name("right")
            scope = self.lookup_scope(name, node.start_byte)
            self.names[-1 if scope is None else scope][name].append((node.start_byte, "value", right))
        self.member_assigns: dict[str, list[Node]] = defaultdict(list)
        for node in found.get("member_assign", ()):
            prop = node.child_by_field_name("left").child_by_field_name("property")
            if prop is not None:
                self.member_assigns[self.text(prop)].append(node)
        for node in found.get("call", ()):
            self.calls[self.callee_name(node.child_by_field_name("function"))].append(node)
        self.returns: dict[int, list[Node]] = defaultdict(list)
        for node in found.get("return", ()):
            self.returns[self.function_scope(self.scope_at(node.start_byte))].append(node)
        self.classes = sorted(found.get("class", ()), key=lambda n: n.start_byte)
        # Millions of nodes in a large app: keep only the ones that are looked at again.
        for name in ("scope", "function", "let", "var", "assign", "member_assign", "return", "class"):
            found.pop(name, None)
        self.scopes = [n if self.is_function[i] else None for i, n in enumerate(scopes)]
        self.class_starts = [n.start_byte for n in self.classes]

    def text(self, node: Node | None) -> str:
        return self.source[node.start_byte:node.end_byte].decode("utf-8", "replace") if node is not None else ""

    # -- scopes ------------------------------------------------------------ #
    def scope_at(self, position: int) -> int:
        """The innermost scope that starts before *position* and is still open."""
        i = bisect_right(self.starts, position) - 1
        while i >= 0 and self.ends[i] <= position:
            i = self.parents[i]
        return i

    def _scope_index(self, node: Node) -> int:
        i = self.scope_at(node.start_byte)
        while i >= 0 and (self.scopes[i] is None or self.scopes[i].id != node.id):
            i = self.parents[i]
        return i

    def function_scope(self, scope: int) -> int:
        while scope >= 0 and not self.is_function[scope]:
            scope = self.parents[scope]
        return scope

    def enclosing_class(self, position: int) -> Node | None:
        i = bisect_right(self.class_starts, position) - 1
        best = None
        for node in reversed(self.classes[max(0, i - 200):i + 1]):
            if node.end_byte > position:
                best = node
                break
        return best

    def _declare(self, scope: int, pattern: Node | None, value: Node | None, at: int) -> None:
        if pattern is None:
            return
        if pattern.type == "identifier":
            if value is not None:
                self.names[scope][self.text(pattern)].append((at, "value", value))
            else:
                self.names[scope].setdefault(self.text(pattern), [])
            return
        for name, path in self.pattern(pattern):
            self.names[scope][name].append((at, path, value))

    def pattern(self, node: Node, path: tuple = ()) -> Iterator[tuple[str, tuple]]:
        """Names bound by a destructuring pattern, with where each value comes from."""
        kind = node.type
        if kind in ("identifier", "shorthand_property_identifier_pattern"):
            name = self.text(node)
            yield name, path + ((name,) if kind.startswith("shorthand") else ())
        elif kind == "object_pattern":
            for child in node.named_children:
                if child.type == "pair_pattern":
                    key = self.key(child.child_by_field_name("key"))
                    yield from self.pattern(child.child_by_field_name("value"), path + (key,))
                elif child.type == "object_assignment_pattern":
                    yield from self.pattern(child.child_by_field_name("left"), path)
                elif child.type == "rest_pattern" and child.named_children:
                    yield from self.pattern(child.named_children[0], path)
                else:
                    yield from self.pattern(child, path)
        elif kind == "array_pattern":
            for i, child in enumerate(node.named_children):
                yield from self.pattern(child, path + (i,))
        elif kind == "assignment_pattern":
            yield from self.pattern(node.child_by_field_name("left"), path)

    def parameters(self, function: Node) -> list[Node]:
        single = function.child_by_field_name("parameter")
        if single is not None:
            return [single]
        many = function.child_by_field_name("parameters")
        return [n for n in many.named_children if n.type != "comment"] if many is not None else []

    def _read_parameters(self, scope: int) -> None:
        self.params_read.add(scope)
        table = self.names[scope]
        function = self.scopes[scope]
        for i, node in enumerate(self.parameters(function)):
            default = None
            if node.type == "assignment_pattern":
                default = node.child_by_field_name("right")
                node = node.child_by_field_name("left")
            if node.type == "rest_pattern" and node.named_children:
                table[self.text(node.named_children[0])].insert(0, (-1, "rest", i))
                continue
            for name, path in self.pattern(node):
                table[name].insert(0, (-1, "param", (i, path, default)))
        name = function.child_by_field_name("name")
        if name is not None and function.type == "function_expression":
            table.setdefault(self.text(name), []).append((function.start_byte, "value", function))

    def lookup_scope(self, name: str, position: int) -> int | None:
        scope = self.scope_at(position)
        while True:
            if scope >= 0 and self.is_function[scope] and scope not in self.params_read:
                self._read_parameters(scope)
            table = self.names.get(scope)
            if table is not None and name in table:
                return scope
            if scope < 0:
                return None
            scope = self.parents[scope]

    # -- small readers ------------------------------------------------------ #
    def key(self, node: Node | None) -> str:
        if node is None:
            return ""
        if node.type == "string":
            return self.text(node)[1:-1]
        if node.type == "computed_property_name" and node.named_children and node.named_children[0].type == "string":
            return self.text(node.named_children[0])[1:-1]
        return self.text(node)

    def callee_name(self, node: Node | None) -> str:
        while node is not None and node.type in ("parenthesized_expression", "sequence_expression"):
            node = node.named_children[-1] if node.named_children else None
        if node is None:
            return ""
        if node.type == "member_expression":
            return self.text(node.child_by_field_name("property"))
        return self.text(node) if node.type in ("identifier", "import") else ""

    def kept_as(self, name: str) -> list[str]:
        """Property names the variable *name* is stored under in object literals."""
        if not hasattr(self, "_kept"):
            self._kept: dict[str, set[str]] = defaultdict(set)
            for node in self.found.get("kept", ()):
                if node.type == "pair":
                    self._kept[self.text(node.child_by_field_name("value"))].add(self.key(node.child_by_field_name("key")))
                else:
                    self._kept[self.text(node)].add(self.text(node))
        return sorted(p for p in self._kept.get(name, ()) if len(p) > 2)[:10]

    def first_argument(self, name: str) -> list[Node]:
        """Calls whose first argument is the variable *name*."""
        if not hasattr(self, "_first"):
            self._first: dict[str, list[Node]] = defaultdict(list)
            for call in self.found.get("call", ()):
                node = call.child_by_field_name("arguments")
                if node is not None and node.type == "arguments" and node.named_child_count in (1, 2):
                    first = node.named_children[0]
                    if first.type == "identifier":
                        self._first[self.text(first)].append(call)
        return self._first.get(name, [])

    def passed(self, name: str) -> list[Node]:
        """Calls that hand the function *name* over as their second argument."""
        if not hasattr(self, "_passed"):
            self._passed: dict[str, list[Node]] = defaultdict(list)
            for call in self.found.get("call", ()):
                node = call.child_by_field_name("arguments")
                if node is not None and node.type == "arguments" and 2 <= node.named_child_count <= 4:
                    second = node.named_children[1]
                    if second.type == "identifier":
                        self._passed[self.text(second)].append(call)
        return self._passed.get(name, [])

    def arguments(self, call: Node) -> list[Node]:
        node = call.child_by_field_name("arguments")
        return [n for n in node.named_children if n.type != "comment"] if node is not None and \
            node.type == "arguments" else []


# --------------------------------------------------------------------------- #
# The whole program
# --------------------------------------------------------------------------- #

_ESCAPE = re.compile(r"\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|u\{([0-9a-fA-F]+)\}|(.))", re.S)


def _unescape(value: str) -> str:
    if "\\" not in value:
        return value
    plain = {"n": "\n", "t": "\t", "r": "\r", "b": "", "f": "", "v": "", "0": "", "\n": ""}

    def one(m: re.Match) -> str:
        code = m.group(1) or m.group(2) or m.group(3)
        try:
            return chr(int(code, 16)) if code else plain.get(m.group(4), m.group(4))
        except (ValueError, OverflowError):
            return ""
    return _ESCAPE.sub(one, value)


class Program:
    def __init__(self, files: Iterable[tuple[str, str]]):
        parser = Parser(_LANGUAGE)
        self.files = [File(i, url, code, parser) for i, (url, code) in enumerate(files)]
        self.by_url = {f.url: f for f in self.files}
        self.assume: dict[tuple, Env] = {}
        self.complete = True
        self.depth = 0
        self.volatile = 0  # goes up when a value depends on the caller chosen, or on a cut-off
        self.known: dict[tuple, Any] = {}
        self.targets: dict[tuple, Any] = {}
        self.sites: dict[tuple, tuple] = {}
        self.paths: dict[tuple, bool] = {}
        self.work = 0       # evaluation steps, limited per request so that no file can stall the scan
        self.work_limit = 10 ** 9
        self.exports: dict[int, dict[str, tuple]] = {}
        self.imports: dict[tuple[int, str], list[tuple[File, str]]] = defaultdict(list)
        self.modules: dict[str, tuple[File, Node]] = {}
        self.module_exports: dict[str, dict[str, tuple]] = {}
        self.module_functions: dict[tuple, str] = {}
        self.constants: dict[str, set[str]] = defaultdict(set)
        self.aliases: dict[str, list[tuple[File, str]]] = defaultdict(list)
        self.wrappers: set[tuple] = set()
        self._active: set = set()
        for f in self.files:
            self._link(f)
        for f in self.files:
            self._find_module_exports(f)
            for name in ("import", "export", "constant", "module", "turbo"):
                f.found.pop(name, None)
        self._default_base: Any = None
        self._only_base: Any = None

    # -- imports, exports, bundler modules ----------------------------------- #
    def _link(self, f: File) -> None:
        exports = self.exports.setdefault(f.index, {})
        for node in f.found.get("import", ()):
            source = node.child_by_field_name("source")
            clause = next((c for c in node.named_children if c.type == "import_clause"), None)
            if source is None or clause is None:
                continue
            url = urljoin(f.url, f.key(source))
            for part in clause.named_children:
                if part.type == "identifier":
                    pairs = [("default", f.text(part))]
                elif part.type == "namespace_import":
                    pairs = [("*", f.text(part.named_children[0]))]
                else:
                    pairs = [(f.key(s.child_by_field_name("name")),
                              f.text(s.child_by_field_name("alias") or s.child_by_field_name("name")))
                             for s in part.named_children if s.type == "import_specifier"]
                for public, local in pairs:
                    f.names[-1][local].append((node.start_byte, "import", (url, public)))
                    target = self.by_url.get(url)
                    if target is not None:
                        self.imports[(target.index, public)].append((f, local))
        for node in f.found.get("export", ()):
            source = node.child_by_field_name("source")
            for child in node.named_children:
                if child.type == "export_clause":
                    for s in child.named_children:
                        if s.type == "export_specifier":
                            local = f.key(s.child_by_field_name("name"))
                            public = f.key(s.child_by_field_name("alias") or s.child_by_field_name("name"))
                            exports[public] = ("import", (urljoin(f.url, f.key(source)), local)) if source is not None \
                                else ("name", local)
            declared = node.child_by_field_name("declaration")
            if declared is not None:
                name = declared.child_by_field_name("name")
                if name is not None:
                    exports[f.text(name)] = ("name", f.text(name))
                for d in declared.named_children:
                    if d.type == "variable_declarator" and d.child_by_field_name("name").type == "identifier":
                        name = f.text(d.child_by_field_name("name"))
                        exports[name] = ("name", name)
            value = node.child_by_field_name("value")
            if value is not None:
                exports["default"] = ("node", value)
        for node in f.found.get("constant", ()):
            value = node.child_by_field_name("value")
            if value.end_byte - value.start_byte < 200:
                raw = f.text(value)[1:-1]
                if raw.startswith(("/", "http://", "https://", "ws://", "wss://")) and len(raw) > 1:
                    self.constants[f.text(node.child_by_field_name("key"))].add(raw)
        for node in f.found.get("module", ()):
            function = node if node.type == "method_definition" else node.child_by_field_name("value")
            key = f.key(node.child_by_field_name("name" if node.type == "method_definition" else "key"))
            if 0 < len(f.parameters(function)) <= 3:
                self.modules.setdefault(key, (f, function))
                self.module_functions[(f.index, function.id)] = key
        for node in f.found.get("turbo", ()):
            # Turbopack: [chunk, 123, (e, t, n) => {...}, 456, ...]
            before = node.prev_named_sibling
            while before is not None and before.type == "number":
                self.modules.setdefault(f.text(before), (f, node))
                self.module_functions.setdefault((f.index, node.id), f.text(before))
                before = before.prev_named_sibling
        for scope, table in f.names.items():
            for name, entries in table.items():
                for _, kind, _value in entries:
                    if isinstance(kind, tuple) and kind and isinstance(kind[-1], str) and len(kind[-1]) > 2:
                        self.aliases[kind[-1]].append((f, name))

    def _module_at(self, f: File, position: int) -> str | None:
        scope = f.function_scope(f.scope_at(position))
        while scope >= 0:
            key = self.module_functions.get((f.index, f.scopes[scope].id))
            if key is not None:
                return key
            scope = f.function_scope(f.parents[scope])
        return None

    def _find_module_exports(self, f: File) -> None:
        if not self.modules:
            return
        for call in f.calls.get("d", ()):  # r.d(t, {Z: () => x})
            args = f.arguments(call)
            if len(args) == 2 and args[1].type == "object" and (key := self._module_at(f, call.start_byte)):
                table = self.module_exports.setdefault(key, {})
                for pair in args[1].named_children:
                    if pair.type in ("pair", "method_definition"):
                        name = f.key(pair.child_by_field_name("key") or pair.child_by_field_name("name"))
                        getter = pair.child_by_field_name("value") if pair.type == "pair" else pair
                        if getter is not None and getter.type in _FUNCTIONS and (value := self._getter(f, getter)):
                            table[name] = (f, value)
        for call in f.calls.get("s", ()):  # Turbopack: e.s(["name", () => x, "other", 0, value], 123)
            args = f.arguments(call)
            if args and args[0].type == "array" and (key := self._module_at(f, call.start_byte)):
                table = self.module_exports.setdefault(key, {})
                items = args[0].named_children
                for i, item in enumerate(items[:-1]):
                    if item.type == "string":
                        nxt = items[i + 1]
                        if nxt.type == "number" and i + 2 < len(items):
                            table[f.key(item)] = (f, items[i + 2])
                        elif nxt.type in _FUNCTIONS and (value := self._getter(f, nxt)):
                            table[f.key(item)] = (f, value)
        for prop, nodes in f.member_assigns.items():  # t.Z = x, e.exports = x
            for node in nodes:
                owner = node.child_by_field_name("left").child_by_field_name("object")
                if owner.type != "identifier" or (key := self._module_at(f, node.start_byte)) is None:
                    continue
                file, function = self.modules[key]
                names = [file.text(p) for p in file.parameters(function)]
                name = f.text(owner)
                if prop == "exports" and names and name == names[0]:
                    self.module_exports.setdefault(key, {})["*"] = (f, node.child_by_field_name("right"))
                elif len(names) > 1 and name == names[1]:
                    right = node.child_by_field_name("right")
                    if right.type != "undefined" and f.text(right) != "void 0":
                        self.module_exports.setdefault(key, {})[prop] = (f, right)

    @staticmethod
    def _getter(f: File, function: Node) -> Node | None:
        body = function.child_by_field_name("body")
        if body is None:
            return None
        if body.type != "statement_block":
            return body
        for statement in body.named_children:
            if statement.type == "return_statement" and statement.named_children:
                return statement.named_children[0]
        return None

    def _export(self, module: Any, name: str) -> Any:
        """The value a module exports as *name*."""
        if isinstance(module, File):
            entry = self.exports[module.index].get(name)
            if entry is None:
                return HOLE
            kind, value = entry
            if kind == "import":
                source = self.by_url.get(value[0])
                return self._export(source, value[1]) if source is not None else HOLE
            if kind == "node":
                return self.evaluate(module, value, None)
            return self.name(module, value, len(module.source), None, top=True)
        table = self.module_exports.get(module, {})
        if name in table:
            f, node = table[name]
            return self.evaluate(f, node, None)
        if "*" in table:
            f, node = table["*"]
            whole = self.evaluate(f, node, None)
            return whole if name == "default" else self.member(whole, name)
        return HOLE

    # -- evaluation ----------------------------------------------------------- #
    def evaluate(self, f: File, node: Node | None, env: Env | None) -> Any:
        if node is None:
            return HOLE
        self.work += 1
        if self.depth > _MAX_DEPTH or self.work > self.work_limit:
            self.volatile += 1
            return HOLE
        kind = node.type
        cache = env is None and kind in ("identifier", "member_expression", "call_expression", "new_expression")
        if cache and (key := (f.index, node.id)) in self.known:
            return self.known[key]
        self.depth += 1
        before = self.volatile
        try:
            value = self._evaluate(f, node, env)
        finally:
            self.depth -= 1
        if cache and self.volatile == before:
            self.known[key] = value
        return value

    def _evaluate(self, f: File, node: Node, env: Env | None) -> Any:
        kind = node.type
        if kind == "string":
            return Text((_unescape(f.text(node)[1:-1]),))
        if kind == "template_string":
            parts: list[Any] = []
            for child in node.named_children:
                if child.type == "template_substitution":
                    parts.append(self.evaluate(f, child.named_children[0] if child.named_children else None, env))
                else:
                    parts.append(_unescape(f.text(child)))
            return text(*parts) if parts else Text(("",))
        if kind == "number":
            return Text((f.text(node),))
        if kind in ("true", "false"):
            return Text((kind,))
        if kind == "identifier":
            return self.name(f, f.text(node), node.start_byte, env)
        if kind == "member_expression":
            return self._member_expression(f, node, env)
        if kind == "binary_expression":
            left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
            operator = f.text(node.child_by_field_name("operator"))
            if operator == "+":
                return text(self.evaluate(f, left, env), self.evaluate(f, right, env))
            if operator in ("||", "??"):
                first = self.evaluate(f, left, env)
                if isinstance(first, Hole) or (isinstance(first, Text) and first.literal in ("", "false")):
                    second = self.evaluate(f, right, env)
                    return first if isinstance(second, Hole) else second
                return first
            if operator == "&&":
                return self.evaluate(f, right, env)
            return HOLE
        if kind == "ternary_expression":
            a = self.evaluate(f, node.child_by_field_name("consequence"), env)
            b = self.evaluate(f, node.child_by_field_name("alternative"), env)
            if isinstance(a, (Text, Choice)) and isinstance(b, (Text, Choice)) and a != b:
                options = (*(a.options if isinstance(a, Choice) else (a,)), *(b.options if isinstance(b, Choice) else (b,)))
                return Choice(tuple(dict.fromkeys(options))[:4])
            return b if isinstance(a, Hole) else a
        if kind in ("parenthesized_expression", "sequence_expression"):
            return self.evaluate(f, node.named_children[-1] if node.named_children else None, env)
        if kind in ("await_expression", "spread_element", "non_null_expression"):
            return self.evaluate(f, node.named_children[0] if node.named_children else None, env)
        if kind == "assignment_expression":
            return self.evaluate(f, node.child_by_field_name("right"), env)
        if kind == "object":
            return Obj(f, node, env)
        if kind == "array":
            items: list[Any] = []
            for child in node.named_children[:20]:
                item = self.evaluate(f, child, env)
                items += item.items if child.type == "spread_element" and isinstance(item, Arr) else [item]
            return Arr(items)
        if kind in _FUNCTIONS:
            return Fn(f, node, env)
        if kind in ("class", "class_declaration"):
            return ClassValue(f, node, env)
        if kind == "subscript_expression":
            owner, index = node.child_by_field_name("object"), node.child_by_field_name("index")
            if f.text(owner) == "arguments" and index.type == "number":  # Babel's default parameters
                scope = f.function_scope(f.scope_at(node.start_byte))
                return self._parameter((f.index, f.scopes[scope].id), int(f.text(index)), env) if scope >= 0 else HOLE
            whole = self.evaluate(f, owner, env)
            if index.type == "number":
                return self._item(whole, int(f.text(index))) if f.text(index).isdigit() else HOLE
            return self.member(whole, f.key(index)) if index.type == "string" else HOLE
        if kind == "this":
            return self._this(f, node.start_byte, env)
        if kind == "call_expression":
            return self._call(f, node, env)
        if kind == "new_expression":
            return self._new(f, node, env)
        return HOLE

    def _this(self, f: File, position: int, env: Env | None) -> Any:
        scope = f.scope_at(position)
        while scope >= 0:
            node = f.scopes[scope]
            if node is None:
                scope = f.parents[scope]
                continue
            if node.type == "method_definition" or node.type.startswith("function"):
                bound = env.find((f.index, node.id)) if env else None
                owner = getattr(bound, "this", None) if bound else None
                if owner is not None:
                    return owner
                parent = node.parent
                if parent is not None and parent.type == "object":
                    return Obj(f, parent, env)
                if parent is not None and parent.type == "pair" and parent.parent is not None:
                    return Obj(f, parent.parent, env)
                if node.type == "method_definition":
                    break
            scope = f.parents[scope]
        cls = f.enclosing_class(position)
        return Instance(f, cls, None) if cls is not None else HOLE

    def name(self, f: File, name: str, position: int, env: Env | None, top: bool = False) -> Any:
        if name == "undefined":
            return HOLE
        scope = -1 if top else f.lookup_scope(name, position)
        if scope is None:
            if name in ("window", "globalThis", "self", "document"):
                return Hole("window")
            return Hole("location") if name == "location" else HOLE
        guard = (f.index, scope, name)
        entries = f.names[scope].get(name) or []
        if guard in self._active:
            self.volatile += 1
            return HOLE
        if not entries:
            return HOLE
        self._active.add(guard)
        try:
            if len(entries) == 1:
                return self._entry(f, scope, name, entries[0], env)
            # Assigned more than once: the closest one before, that says something.
            before = [e for e in entries if e[0] < position] or entries
            values = [self._entry(f, scope, name, e, env) for e in before[-6:]]
            known = [v for v in values if not isinstance(v, Hole)]
            return known[-1] if known else values[-1]
        finally:
            self._active.discard(guard)

    def _entry(self, f: File, scope: int, name: str, entry: tuple, env: Env | None) -> Any:
        _, kind, value = entry
        if kind == "value":
            result = self.evaluate(f, value, env)
            if isinstance(result, Record) and result.kind == "form":
                return self._appended(f, scope, name, result, env)
            return Hole(name) if result == HOLE and len(name) > 2 else result
        if kind == "import":
            url, public = value
            source = self.by_url.get(url)
            if source is None:
                return HOLE
            return Namespace(source) if public == "*" else self._export(source, public)
        if kind == "param":
            index, path, default = value
            function = (f.index, f.scopes[scope].id)
            result = self._parameter(function, index, env)
            for step in path:
                result = self.member(result, step) if isinstance(step, str) else self._item(result, step)
            if isinstance(result, Hole) and default is not None and not path:
                given = self.evaluate(f, default, env)
                return given if not isinstance(given, Hole) else result
            if isinstance(result, Hole) and not result.name:
                return Hole(str(path[-1]) if path else name if len(name) > 2 else "")
            return result
        if kind == "rest":
            function = (f.index, f.scopes[scope].id)
            self.volatile += 1
            bound = (env.find(function) if env else None) or self.assume.get(function)
            if bound is None:
                return HOLE
            return Arr([self.evaluate(bound.file, a, bound.site) for a in bound.args[value:]])
        result = self.evaluate(f, value, env)  # destructuring
        for step in kind:
            result = self.member(result, step) if isinstance(step, str) else self._item(result, step)
        return result

    def _parameter(self, function: tuple, index: int, env: Env | None) -> Any:
        f, node = self.files[function[0]], None
        module = self.module_functions.get(function)
        if module is not None:
            return Hole(("module", "exports", "require")[min(index, 2)] + ":" + module)
        self.volatile += 1
        bound = (env.find(function) if env else None) or self.assume.get(function)
        if bound is None:
            return Sym(function, index)
        if index >= len(bound.args):
            return HOLE
        node = bound.args[index]
        if any(a.type == "spread_element" for a in bound.args[:index + 1]):
            for a in bound.args[:index + 1]:
                if a.type == "spread_element":
                    rest = self.evaluate(bound.file, a, bound.site)
                    at = index - bound.args.index(a)
                    return rest.items[at] if isinstance(rest, Arr) and at < len(rest.items) else HOLE
        f = bound.file
        return self.evaluate(f, node, bound.site)

    @staticmethod
    def _item(value: Any, index: int) -> Any:
        return value.items[index] if isinstance(value, Arr) and index < len(value.items) else HOLE

    def _member_expression(self, f: File, node: Node, env: Env | None) -> Any:
        prop = f.text(node.child_by_field_name("property"))
        owner = node.child_by_field_name("object")
        if owner.type in ("import", "meta_property"):
            return Hole("meta")
        whole = self.evaluate(f, owner, env)
        value = self.member(whole, prop)
        if prop == "value" and isinstance(value, Hole) and isinstance(whole, (Obj, Record)):
            return whole  # Vue: ref({...}).value
        if isinstance(value, Hole) and not value.name:
            # Property names survive minification: a URL kept under this name
            # anywhere, and only one, is very likely the one meant.
            known = self.constants.get(prop, ())
            if len(prop) > 3 and len(known) == 1 and re.search(r"url|base|host|api|endpoint|path|prefix", prop, re.I):
                return Text((next(iter(known)),))
            return Hole(prop if len(prop) > 2 else "")
        return value

    def member(self, owner: Any, prop: str) -> Any:
        if self.depth > _MAX_DEPTH:
            self.volatile += 1
            return HOLE
        self.depth += 1
        try:
            return self._member(owner, prop)
        finally:
            self.depth -= 1

    def _member(self, owner: Any, prop: str) -> Any:
        if isinstance(owner, Hole):
            if owner.name == "window" and prop in ("location", "window", "document"):
                return Hole(prop if prop == "location" else "window")
            if owner.name == "location":
                return {"origin": ORIGIN, "host": HOST, "hostname": HOST, "protocol": Hole("location.protocol")}.get(prop, HOLE)
            if owner.name.startswith("require:"):
                return Hole(f"{owner.name}.{prop}") if prop in ("n", "i", "t") else HOLE
            return HOLE
        if isinstance(owner, Sym):
            return Sym(owner.function, owner.index, f"{owner.name}.{prop}".strip("."))
        if isinstance(owner, Record):
            if prop in owner.values:
                return owner.values[prop]
            guess: Any = HOLE
            for other in reversed(owner.rest):
                value = self.member(other, prop)
                if isinstance(other, Sym):  # {path: "/users", ...options}: nothing says options has a path
                    guess = value
                elif not isinstance(value, Hole):
                    return value
            return guess
        if isinstance(owner, Namespace):
            return self._export(owner.module, prop)
        if isinstance(owner, Ref):
            inner = self._unwrap(owner)
            return inner if prop in ("value", "current") and not owner.store else self.member(inner, prop)
        if isinstance(owner, Choice):
            return HOLE
        if isinstance(owner, Obj):
            return self._property(owner, prop)
        if isinstance(owner, Instance):
            return self._instance_member(owner, prop)
        if isinstance(owner, ClassValue):
            for child in self._class_body(owner):
                if owner.file.key(child.child_by_field_name("name") or child.child_by_field_name("property")) == prop:
                    if child.type == "method_definition":
                        return Fn(owner.file, child, owner.env, owner)
                    return self.evaluate(owner.file, child.child_by_field_name("value"), owner.env)
        if isinstance(owner, Text) and prop in ("href", "pathname", "value", "current"):
            return owner
        return HOLE

    def _unwrap(self, ref: Ref) -> Any:
        if isinstance(ref.content, Fn):
            return self._result(ref.content, ref.content.file, [], None)
        return ref.content

    def _property(self, owner: Obj, prop: str) -> Any:
        f, result = owner.file, HOLE
        for child in reversed(owner.node.named_children):
            kind = child.type
            if kind == "pair" and f.key(child.child_by_field_name("key")) == prop:
                value = self.evaluate(f, child.child_by_field_name("value"), owner.env)
                if isinstance(value, Fn):
                    value.this = owner
                return value
            if kind == "method_definition" and f.key(child.child_by_field_name("name")) == prop:
                if f.source[child.start_byte:child.start_byte + 4] == b"get " and (got := self._getter(f, child)):
                    return self.evaluate(f, got, owner.env)
                return Fn(f, child, owner.env, owner)
            if kind == "shorthand_property_identifier" and f.text(child) == prop:
                return self.name(f, prop, child.start_byte, owner.env)
            if kind == "spread_element" and isinstance(result, Hole):
                inner = self.member(self.evaluate(f, child, owner.env), prop)
                if not isinstance(inner, Hole):
                    result = inner
        return result

    @staticmethod
    def _class_body(cls: Instance | ClassValue) -> list[Node]:
        body = cls.node.child_by_field_name("body")
        return body.named_children if body is not None else []

    def _instance_member(self, owner: Instance, prop: str) -> Any:
        f = owner.file
        guard = (f.index, owner.node.id, prop)
        if guard in self._active:
            self.volatile += 1
            return HOLE
        self._active.add(guard)
        try:
            for child in self._class_body(owner):
                if child.type == "method_definition" and f.key(child.child_by_field_name("name")) == prop:
                    if f.source[child.start_byte:child.start_byte + 4] == b"get " and (got := self._getter(f, child)):
                        return self.evaluate(f, got, owner.env)
                    return Fn(f, child, owner.env, owner)
            result: Any = HOLE
            for child in self._class_body(owner):
                if child.type in ("field_definition", "public_field_definition") and \
                        f.key(child.child_by_field_name("property")) == prop:
                    value = child.child_by_field_name("value")
                    if value is not None:
                        result = self.evaluate(f, value, owner.env)
                        if isinstance(result, Fn):
                            result.this = owner
            if isinstance(result, Hole):  # this.x = ... in the constructor or a method
                for node in f.member_assigns.get(prop, ()):
                    if owner.node.start_byte < node.start_byte < owner.node.end_byte and \
                            node.child_by_field_name("left").child_by_field_name("object").type == "this":
                        result = self.evaluate(f, node.child_by_field_name("right"), owner.env)
                        if not isinstance(result, Hole):
                            break
            if isinstance(result, Hole):
                heritage = next((c for c in owner.node.named_children if c.type == "class_heritage"), None)
                if heritage is not None and heritage.named_children:
                    parent = self.evaluate(f, heritage.named_children[-1], owner.env)
                    if isinstance(parent, ClassValue):
                        env = self._super_call(owner, parent)
                        found = self._instance_member(Instance(parent.file, parent.node, env), prop)
                        if isinstance(found, Fn):
                            found.this = owner
                        return found
            return result
        finally:
            self._active.discard(guard)

    def _constructor(self, cls: Instance | ClassValue) -> Node | None:
        return next((c for c in self._class_body(cls) if c.type == "method_definition"
                     and cls.file.text(c.child_by_field_name("name")) == "constructor"), None)

    def _super_call(self, owner: Instance, parent: ClassValue) -> Env | None:
        """Arguments ``super(...)`` passes to the parent's constructor."""
        target = self._constructor(parent)
        if target is None:
            return parent.env
        function = (parent.file.index, target.id)
        own = self._constructor(owner)
        if own is None:
            bound = owner.env
            return Env(function, bound.file, bound.args, bound.site, parent.env) if bound else parent.env
        for call in owner.file.found.get("call", ()):
            if own.start_byte < call.start_byte < own.end_byte and call.child_by_field_name("function").type == "super":
                return Env(function, owner.file, owner.file.arguments(call), owner.env, parent.env)
        return parent.env

    # -- calls ------------------------------------------------------------------ #
    def _new(self, f: File, node: Node, env: Env | None) -> Any:
        constructor = node.child_by_field_name("constructor")
        name, args = f.text(constructor)[-40:], f.arguments(node)
        if name == "FormData":
            return Record(kind="form")
        if name == "URLSearchParams":
            return self.evaluate(f, args[0], env) if args else Record(kind="form")
        if name in ("URL", "Request", "window.URL", "globalThis.URL") and args:
            first = self.evaluate(f, args[0], env)
            if name != "Request" and len(args) > 1 and isinstance(first, Text) and first.parts and \
                    isinstance(first.parts[0], str) and first.parts[0].startswith("/"):
                base = self.evaluate(f, args[1], env)
                if isinstance(base, Text) and base.literal and (m := re.match(r"https?://[^/]+", base.literal)):
                    return text(m.group(0), first)
            return first
        while constructor.type == "parenthesized_expression" and constructor.named_children:
            constructor = constructor.named_children[0]
        if constructor.type == "binary_expression":  # Angular: new (t || Service)(inject(Http))
            constructor = constructor.child_by_field_name("right")
        cls = self.evaluate(f, constructor, env)
        if isinstance(cls, ClassValue):
            target = self._constructor(cls)
            holder = Instance(cls.file, cls.node, cls.env)
            if target is not None:
                holder.env = Env((cls.file.index, target.id), f, args, env, cls.env)
            else:
                heritage = next((c for c in cls.node.named_children if c.type == "class_heritage"), None)
                if heritage is not None:
                    holder.env = Env((cls.file.index, cls.node.id), f, args, env, cls.env)
            return holder
        return HOLE

    def _call(self, f: File, node: Node, env: Env | None) -> Any:
        callee = node.child_by_field_name("function")
        name, args = f.callee_name(callee), f.arguments(node)
        if name in _SAME and args and callee.type == "identifier":
            return self.evaluate(f, args[0], env)
        if callee.type == "member_expression":
            owner = callee.child_by_field_name("object")
            owner_text = f.text(owner) if owner.end_byte - owner.start_byte < 30 else ""
            if name == "stringify" and owner_text == "JSON" and args:
                return self.evaluate(f, args[0], env)
            if owner_text == "Object" and name == "assign":
                parts = [self.evaluate(f, arg, env) for arg in args]
                return Record(rest=[p for p in parts if isinstance(p, (Sym, Obj, Record))])
            if name == "concat":
                return text(self.evaluate(f, owner, env), *(self.evaluate(f, a, env) for a in args))
            if name in ("create", "extend", "instance"):
                if args and args[0].type == "object" or name == "create" and not args:
                    base = HOLE
                    if args:
                        options = Obj(f, args[0], env)
                        for key in ("baseURL", "baseUrl", "prefixUrl", "prefix"):
                            base = self.member(options, key)
                            if not isinstance(base, Hole):
                                break
                        if isinstance(base, Hole) and not self._mentions(f, args[0], (
                                "baseURL", "baseUrl", "prefixUrl", "headers", "timeout", "withCredentials", "adapter")):
                            return HOLE
                    elif not re.search(r"axios|http", owner_text, re.I):
                        return HOLE
                    return Client(base)
            if name in ("join",) and args:
                items = self.evaluate(f, owner, env)
                if isinstance(items, Arr):
                    glue = self.evaluate(f, args[0], env)
                    parts: list[Any] = []
                    for i, item in enumerate(items.items):
                        parts += [glue, item] if i else [item]
                    return text(*parts) if parts else HOLE
            if name in ("replace", "toUpperCase") or name in _KEEP:
                value = self.evaluate(f, owner, env)
                if name == "replace" and len(args) == 2 and isinstance(value, Text) and args[0].type == "string":
                    old = f.key(args[0])
                    if old and value.parts and any(isinstance(p, str) and old in p for p in value.parts):
                        new = self.evaluate(f, args[1], env)
                        parts = []
                        for p in value.parts:
                            if isinstance(p, str) and old in p:
                                head, tail = p.split(old, 1)
                                parts += [head, new, tail]
                            else:
                                parts.append(p)
                        return text(*parts)
                if name == "toUpperCase" and isinstance(value, Text) and value.literal:
                    return Text((value.literal.upper(),))
                return value if isinstance(value, (Text, Sym, Choice)) else HOLE
            if name == "fromEntries" or name == "bind":
                return self.evaluate(f, owner, env) if name == "bind" else HOLE
        if name in _HOOKS and args:
            return self.evaluate(f, args[0], env)
        if len(args) == 2 and args[1].type == "array" and args[1].named_children and args[0].type == "identifier" and \
                all(c.type == "string" for c in args[1].named_children):
            return self.evaluate(f, args[0], env)  # TypeScript's __rest(options, ["path", "query"])
        if name in ("useMemo", "computed") and args:
            made = self.evaluate(f, args[0], env)
            return self._result(made, f, [], env) if isinstance(made, Fn) else HOLE
        if callee.type == "identifier" and args and args[0].type in ("number", "string"):
            required = self.evaluate(f, callee, env)
            if isinstance(required, Hole) and required.name.startswith("require:"):
                return Namespace(f.key(args[0])) if f.key(args[0]) in self.modules else HOLE
        if name in ("i", "n", "t", "r") and callee.type == "member_expression" and args:
            owner_value = self.evaluate(f, callee.child_by_field_name("object"), env)
            if isinstance(owner_value, Hole) and ":" in owner_value.name:
                if args[0].type in ("number", "string"):
                    return Namespace(f.key(args[0])) if f.key(args[0]) in self.modules else HOLE
                inner = self.evaluate(f, args[0], env)  # require.n(module) -> () => module.default
                if isinstance(inner, Namespace):
                    return Record({"()": inner})
        target = self.evaluate(f, callee, env)
        if isinstance(target, Record) and "()" in target.values:
            return self.member(target.values["()"], "default")
        result = self._result(target, f, args, env) if isinstance(target, Fn) else HOLE
        if isinstance(result, Hole) and args and args[0].type == "identifier" and len(args) <= 2:
            injected = self.evaluate(f, args[0], env)  # Angular: inject(Service)
            if isinstance(injected, ClassValue):
                return Instance(injected.file, injected.node, injected.env)
        if isinstance(target, Ref):
            inner = self._unwrap(target)
            return Ref(inner, store=True) if target.store else inner
        if args and isinstance(result, (Hole, Instance, Fn)) and callee.type != "member_expression":
            if len(args) <= 2 and args[0].type in _FUNCTIONS and not f.parameters(args[0]):
                return Ref(Fn(f, args[0], env))
            if len(args) == 2 and args[1].type in _FUNCTIONS and not f.parameters(args[1]) and \
                    args[0].type in ("string", "template_string", "member_expression"):
                return Ref(Fn(f, args[1], env), store=True)  # defineStore("root", () => {...})
            if len(args) == 1 and args[0].type == "object" and isinstance(result, (Hole, Instance)):
                return Ref(Obj(f, args[0], env))
        return result

    @staticmethod
    def _mentions(f: File, node: Node, keys: tuple) -> bool:
        return any(c.type in ("pair", "shorthand_property_identifier") and
                   f.key(c.child_by_field_name("key") if c.type == "pair" else c) in keys for c in node.named_children)

    def _result(self, function: Fn, f: File, args: list[Node], site: Env | None) -> Any:
        """What a function returns for these arguments, if that is easy to say."""
        if function.key in self._active:
            self.volatile += 1
            return HOLE
        env = Env(function.key, f, args, site, function.env)
        env.this = function.this  # type: ignore[attr-defined]
        body = function.node.child_by_field_name("body")
        if body is None:
            return HOLE
        self._active.add(function.key)
        try:
            if body.type != "statement_block":
                return self.evaluate(function.file, body, env)
            scope = function.file._scope_index(function.node)
            values = []
            for node in function.file.returns.get(scope, ())[:4]:
                if node.named_children:
                    values.append(self.evaluate(function.file, node.named_children[0], env))
            known = [v for v in values if not isinstance(v, Hole)]
            texts = [v for v in known if isinstance(v, Text)]
            if len(texts) > 1 and len(texts) == len(known):
                return Choice(tuple(dict.fromkeys(texts))) if len(set(texts)) > 1 else texts[0]
            return known[-1] if known else HOLE
        finally:
            self._active.discard(function.key)

    def _appended(self, f: File, scope: int, name: str, record: Record, env: Env | None) -> Record:
        """FormData and URLSearchParams are filled by calls: x.append("file", y)."""
        low, high = (0, len(f.source)) if scope < 0 else (f.starts[scope], f.ends[scope])
        values = dict(record.values)
        for method in ("append", "set"):
            for call in f.calls.get(method, ()):
                if low <= call.start_byte < high:
                    owner = call.child_by_field_name("function").child_by_field_name("object")
                    args = f.arguments(call)
                    if owner is not None and owner.type == "identifier" and f.text(owner) == name and len(args) >= 2:
                        key = self.evaluate(f, args[0], env)
                        if isinstance(key, Text) and key.literal:
                            values.setdefault(key.literal, self.evaluate(f, args[1], env))
        return Record(values, record.kind)

    def fields(self, value: Any, depth: int = 0) -> dict[str, Any]:
        """Names and values of an object."""
        if isinstance(value, Record):
            out: dict[str, Any] = {}
            for other in value.rest:
                out.update(self.fields(other, depth + 1))
            return {**out, **value.values}
        if not isinstance(value, Obj) or depth > 4:
            return {}
        out = {}
        f = value.file
        for child in value.node.named_children[:80]:
            if child.type == "pair":
                key = child.child_by_field_name("key")
                if key.type != "computed_property_name":
                    out[f.key(key)] = self.evaluate(f, child.child_by_field_name("value"), value.env)
            elif child.type == "shorthand_property_identifier":
                out[f.text(child)] = self.evaluate(f, child, value.env) if child.type == "identifier" else \
                    self.name(f, f.text(child), child.start_byte, value.env)
            elif child.type == "spread_element":
                out.update(self.fields(self.evaluate(f, child, value.env), depth + 1))
        return out

    # -- requests ----------------------------------------------------------------- #
    def requests(self, seconds: float = 90) -> list[Request]:
        """Every HTTP request the program can be seen to make.

        Stops looking after *seconds*; ``complete`` says whether that happened.
        """
        deadline = time.monotonic() + seconds
        found: dict[tuple, Request] = {}
        later: list[tuple] = []
        for f in self.files:
            senders = {self._receiver(f, call) for verb in _WRITES for call in f.calls.get(verb, ())} - {""}
            for call, kind in self._seeds(f):
                if time.monotonic() > deadline:
                    self.complete = False
                    return list(found.values())
                if kind in VERBS and self._receiver(f, call) not in senders and not self._path_like(f, call):
                    owner = call.child_by_field_name("function").child_by_field_name("object")
                    self.work = 0
                    if not isinstance(self.evaluate(f, owner, None), Client):
                        continue
                target = self._target(f, call) if call.type == "call_expression" else HOLE
                if isinstance(target, Fn):
                    later.append((f, call, kind, target))
                else:
                    self._expand(f, call, kind, found)
        # api.get() -> http.get() -> fetch(): the inner ones first, they lead to the outer.
        around = set()
        for f, call, _, _ in later:
            scope = f.function_scope(f.scope_at(call.start_byte))
            if scope >= 0:
                around.add((f.index, f.scopes[scope].id))
        for f, call, kind, target in sorted(later, key=lambda item: item[3].key in around):
            if time.monotonic() > deadline:
                self.complete = False
                break
            if target.key not in self.wrappers:  # nothing inside it was understood
                self._expand(f, call, kind, found)
        return list(found.values())

    @staticmethod
    def _receiver(f: File, call: Node) -> str:
        callee = call.child_by_field_name("function")
        if callee.type != "member_expression":
            return ""
        owner = callee.child_by_field_name("object")
        return f.text(owner) if owner.end_byte - owner.start_byte < 60 else ""

    @staticmethod
    def _path_like(f: File, call: Node) -> bool:
        args = f.arguments(call)
        if not args:
            return False
        head = f.source[args[0].start_byte:min(args[0].end_byte, args[0].start_byte + 12)]
        return bool(re.match(rb"[\"'`](?:/|https?:|\$\{)", head)) or args[0].type == "binary_expression"

    def _seeds(self, f: File) -> Iterator[tuple[Node, str]]:
        for verb in VERBS:
            for call in f.calls.get(verb, ()):
                if call.child_by_field_name("function").type == "member_expression" and f.arguments(call):
                    yield call, verb
        for name in _FETCH:
            for call in f.calls.get(name, ()):
                yield call, "fetch"
        for call in f.calls.get("open", ()):
            args = f.arguments(call)
            if len(args) >= 2 and (args[0].type not in ("string", "template_string") or
                                   f.text(args[0])[1:-1].lower() in VERBS) and self._receiver(f, call) != "window" and \
                    not (args[1].type in ("string", "template_string") and f.text(args[1])[1:2] in ("_", "")):
                yield call, "open"
        for calls in list(f.calls.values()):
            for call in calls:
                args = f.arguments(call) if call.child_by_field_name("arguments") is not None else []
                if args and args[0].type == "object" and self._mentions(f, args[0], ("url",)) and \
                        self._mentions(f, args[0], ("method", "type", "data", "params", "body", "headers", "query")):
                    yield call, "config"
        for call in f.calls.get("request", ()):
            args = f.arguments(call)
            if len(args) == 1 and args[0].type in ("call_expression", "identifier"):
                yield call, "config"
        for node in f.found.get("url", ()):
            if self._mentions(f, node, ("url",)) and self._mentions(f, node, ("method", "type", "baseURL", "params", "data")) \
                    and (holder := node.parent) is not None and holder.type in ("variable_declarator", "assignment_expression"):
                name = holder.child_by_field_name("name") or holder.child_by_field_name("left")
                low, high = node.end_byte, node.end_byte + 6000
                for call in f.first_argument(f.text(name)):
                    if low < call.start_byte < high and f.scope_at(call.start_byte) >= f.scope_at(node.start_byte):
                        yield call, "config"
        for node in f.found.get("new", ()):
            if f.text(node.child_by_field_name("constructor")).rsplit(".", 1)[-1] in ("WebSocket", "EventSource"):
                yield node, "socket"

    def _read(self, f: File, call: Node, kind: str) -> tuple[Any, Any, Any, Any, bool]:
        """(method, url, body, query, sent by a known client) of a request call."""
        args = [self.evaluate(f, a, None) for a in f.arguments(call)[:4]]
        args += [HOLE] * (4 - len(args))
        get = Text(("GET",))
        if kind == "socket":
            return Text(("WS",)), args[0], HOLE, HOLE, True
        if kind == "open":
            return args[0], args[1], HOLE, HOLE, False
        if kind == "fetch":
            method = self._option(f, call, 1, args[1], "method")
            return (get if isinstance(method, Hole) else method, text(self._base(args[1]), args[0]),
                    self._option(f, call, 1, args[1], "body"), self._option(f, call, 1, args[1], "query", "params"), False)
        client = HOLE
        callee = call.child_by_field_name("function")
        owner = callee.child_by_field_name("object") if callee.type == "member_expression" else callee
        client = self.evaluate(f, owner, None)
        known = isinstance(client, Client)
        base = client.base if known else self.default_base()
        if kind in VERBS and isinstance(client, Hole) and isinstance(base, Hole):
            base = self.only_base()  # `n.default.post(...)`: unknown client, but the site has just one
        if kind == "config":
            method = self._option(f, call, 0, args[0], "method", "type")
            body = self._option(f, call, 0, args[0], "data", "body", "json")
            query = self._option(f, call, 0, args[0], "params", "query")
            if body == query:  # one argument for both: which it is depends on the method
                query = HOLE
            own = self._base(args[0])
            return (get if isinstance(method, Hole) else method, self._join(own if own != "" else base, self._option(f, call, 0, args[0], "url")),
                    body, query, known)
        options = args[2] if kind in _WRITES else args[1]
        body = args[1] if kind in _WRITES else self.member(options, "data")
        if kind in _WRITES and isinstance(body, Obj) and self._mentions(body.file, body.node, ("json",)):
            body = self.member(body, "json")  # ky, got
        own = self._base(options)
        return (Text((kind.upper(),)), self._join(own if own != "" else base, args[0]), body, self.member(options, "params"), known)

    def _option(self, f: File, call: Node, position: int, options: Any, *names: str) -> Any:
        """One of the options of a request, also when set after the object was made."""
        for name in names:
            value = self.member(options, name)
            if isinstance(value, Hole):
                value = self._set_later(f, call, position, name)
            if not isinstance(value, Hole):
                return value
        return HOLE

    def _set_later(self, f: File, call: Node, position: int, prop: str) -> Any:
        """``options.data = x`` between creating the options and sending them."""
        given = f.arguments(call)
        first = given[position] if position < len(given) else None
        if first is None or first.type != "identifier":
            return HOLE
        name, scope = f.text(first), f.function_scope(f.scope_at(call.start_byte))
        low = f.starts[scope] if scope >= 0 else 0
        for node in f.member_assigns.get(prop, ()):
            if low <= node.start_byte < call.start_byte and \
                    f.text(node.child_by_field_name("left").child_by_field_name("object")) == name:
                return self.evaluate(f, node.child_by_field_name("right"), None)
        return HOLE

    def _base(self, options: Any) -> Any:
        for key in ("baseURL", "baseUrl"):
            base = self.member(options, key) if isinstance(options, (Obj, Record)) else HOLE
            if isinstance(base, Sym) and isinstance(options, Obj) and not self._mentions(options.file, options.node, (key,)):
                continue  # {...options}: possible, but nothing says so
            if not isinstance(base, Hole):
                return base
        return ""

    @staticmethod
    def _join(base: Any, url: Any) -> Any:
        first = url.options[0] if isinstance(url, Choice) else url
        if isinstance(first, Text) and first.parts and isinstance(first.parts[0], str) and \
                re.match(r"(?:https?|wss?):|//", first.parts[0]):
            return url
        if isinstance(base, Hole) or base == "" or (isinstance(base, Text) and base.literal == ""):
            return text("", url) if not isinstance(url, Hole) else HOLE
        if isinstance(base, Text) and isinstance(base.parts[-1], str) and base.parts[-1].endswith("/"):
            base = Text((*base.parts[:-1], base.parts[-1].rstrip("/")))
        if isinstance(first, Text) and first.parts and isinstance(first.parts[0], str) and \
                not first.parts[0].startswith(("/", "?")):
            return text(base, "/", url)
        return text(base, url)

    def only_base(self) -> Any:
        """The base URL, if every API client of the program uses the same."""
        if self._only_base is None:
            self._only_base = HOLE
            bases = {value.base for f in self.files for name in ("create", "extend") for call in f.calls.get(name, ())
                     if isinstance(value := self._apart(f, call, 200), Client) and isinstance(value.base, Text)}
            if len(bases) == 1:
                self._only_base = bases.pop()
        return self._only_base

    def default_base(self) -> Any:
        """``axios.defaults.baseURL = "..."``."""
        if self._default_base is None:
            self._default_base = HOLE
            for f in self.files:
                for prop in ("baseURL",):
                    for node in f.member_assigns.get(prop, ()):
                        owner = node.child_by_field_name("left").child_by_field_name("object")
                        if f.text(owner).endswith(".defaults"):
                            self._default_base = self.evaluate(f, node.child_by_field_name("right"), None)
        return self._default_base

    def _expand(self, f: File, call: Node, kind: str, found: dict[tuple, Request]) -> None:
        self.assume = {}
        self.budget: float = 6000
        self.patience = time.monotonic() + 20
        self.deferred: list[tuple] = []
        self._follow(f, call, kind, found, f, 0)
        # Field names of a body handed in by the caller: useful, but second to finding the endpoints.
        self.budget = 6000
        self.patience = time.monotonic() + 10
        while self.deferred and self.budget > 0 and time.monotonic() < self.patience:
            self.assume, symbol, origin, level, in_path = self.deferred.pop(0)
            self._callers_of(symbol, f, call, kind, found, level, 300 if in_path else 4, in_path)
        self.assume = {}

    def _follow(self, f: File, call: Node, kind: str, found: dict[tuple, Request], origin: File, level: int) -> None:
        self.budget -= 1
        self.work, self.work_limit = 0, _MAX_WORK
        method, url, body, query, known = self._read(f, call, kind)
        if level < 7 and self.budget > 0:
            leading, later = self._split(url)
            if isinstance(url, Hole):
                return
            for symbol in [*leading, *self._symbols(method)]:
                if symbol.function not in self.assume and self._callers(symbol.function):
                    self._callers_of(symbol, f, call, kind, found, level, 3000)
                    return
            for symbol in later[-1:]:  # "/api/" + path; but also "/users/" + id, which leads nowhere
                if symbol.function not in self.assume and len(self.deferred) < 2000:
                    self.deferred.insert(0, (dict(self.assume), symbol, origin, level, True))
        self._emit(method, url, body, query, kind, known, origin, found)
        for symbol in [*self._symbols(body), *self._symbols(query)][:2]:
            if level < 7 and symbol.function not in self.assume and len(self.deferred) < 2000:
                self.deferred.append((dict(self.assume), symbol, origin, level, False))

    def _split(self, url: Any) -> tuple[list[Sym], list[Sym]]:
        """Parameters that decide where the URL starts, and the ones further in."""
        if isinstance(url, Sym):
            return [url], []
        leading, later = [], []
        for option in url.options if isinstance(url, Choice) else (url,):
            before = ""
            for part in option.parts if isinstance(option, Text) else ():
                if isinstance(part, str):
                    before += part
                elif isinstance(part, Sym):
                    # base + path is unusable without the path; "/users/" + id is fine.
                    inside = re.search(r"\w", before) and re.search(r"[/=?&:._-]$", before)
                    (later if inside else leading).append(part)
        return leading, later

    def _callers_of(self, symbol: Sym, f: File, call: Node, kind: str, found: dict[tuple, Request], level: int,
                    limit: int, in_path: bool = False) -> None:
        callers = self._callers(symbol.function)
        if callers:
            self.wrappers.add(symbol.function)
        for file, site, env in callers[:limit]:
            if self.budget <= 0 or time.monotonic() > self.patience:
                break
            self.assume[symbol.function] = Env(symbol.function, file, file.arguments(site), env, None)
            if in_path:
                self.work = 0
                value = self._parameter(symbol.function, symbol.index, None)
                for step in symbol.name.split(".") if symbol.name else ():
                    value = self.member(value, step)
                if not isinstance(value, (Text, Choice)) or isinstance(value, Text) and not any(
                        isinstance(p, str) and re.search(r"[A-Za-z]", p) for p in value.parts):
                    self.budget -= 0.1
                    self.assume.pop(symbol.function, None)
                    continue
            self._follow(f, call, kind, found, file, level + 1)
            self.assume.pop(symbol.function, None)

    @staticmethod
    def _symbols(value: Any) -> list[Sym]:
        if isinstance(value, Sym):
            return [value]
        if isinstance(value, Text):
            return [p for p in value.parts if isinstance(p, Sym)]
        if isinstance(value, Choice):
            return [p for o in value.options if isinstance(o, Text) for p in o.parts if isinstance(p, Sym)]
        return []

    def _callers(self, function: tuple) -> list[tuple[File, Node, Env | None]]:
        """Every call of a function that can be attributed to it."""
        cached = self.__dict__.setdefault("_caller_cache", {})
        if function in cached:
            return cached[function]
        cached[function] = []
        f = self.files[function[0]]
        node = next((s for s in f.scopes if s is not None and s.id == function[1]), None)
        out: list[tuple[File, Node, Env | None]] = []
        if node is not None:
            if node.type == "method_definition" and f.text(node.child_by_field_name("name")) == "constructor":
                cached[function] = self._constructions(f, node)
                return cached[function]
            names, loose = self._known_as(f, node)
            seen = set()
            for file, name, exact in names:
                if not exact:
                    continue
                for call in file.passed(name):  # useSWR(url, fetcher)
                    args = file.arguments(call)
                    target = self.evaluate(file, args[1], None)
                    if isinstance(target, Fn) and target.key == function and (file.index, call.id) not in seen:
                        seen.add((file.index, call.id))
                        out.append((file, call, None))
            for file, name, exact in dict.fromkeys(names):
                resolved, unresolved = self._sites(file, name)
                for call in resolved.get(function, ()):
                    if (file.index, call.id) not in seen:
                        seen.add((file.index, call.id))
                        out.append((file, call, None))
                if exact or not loose:
                    continue
                distinctive = len(loose) > 3 and loose not in VERBS and loose not in _COMMON
                for call in unresolved:
                    if file is f and node.start_byte <= call.start_byte < node.end_byte:
                        continue  # get(e) { return this.http.get(base + e) } does not call itself
                    if (file.index, call.id) not in seen and (distinctive or self._sends_path(file, call)) and \
                            self._attributable(file, call, loose):
                        seen.add((file.index, call.id))
                        out.append((file, call, None))
        cached[function] = out
        return out

    def _sites(self, f: File, name: str) -> tuple[dict[tuple, list[Node]], list[Node]]:
        """Calls of *name* in one file: by the function they reach, and the ones nobody knows."""
        key = (f.index, name)
        if key not in self.sites:
            resolved: dict[tuple, list[Node]] = defaultdict(list)
            unresolved = []
            for call in f.calls.get(name, ())[:3000]:
                target = self._target(f, call)
                if isinstance(target, Fn):
                    resolved[target.key].append(call)
                elif isinstance(target, (Hole, Sym)):
                    unresolved.append(call)
            self.sites[key] = (resolved, unresolved)
        return self.sites[key]

    def _target(self, f: File, call: Node) -> Any:
        """What is called, independent of the request being followed."""
        key = (f.index, call.id)
        if key not in self.targets:
            self.targets[key] = self._apart(f, call.child_by_field_name("function"), 400)
        return self.targets[key]

    def _sends_path(self, f: File, call: Node) -> bool:
        """Whether the first argument is a path, so that even ``x.get(...)`` is likely a request."""
        key = (f.index, call.id)
        if key not in self.paths:
            found = self._path_like(f, call)
            args = f.arguments(call)
            if not found and args and args[0].type in ("call_expression", "identifier", "member_expression"):
                value = self._apart(f, args[0], 200)
                value = value.options[0] if isinstance(value, Choice) else value
                found = isinstance(value, Text) and any(isinstance(p, str) and "/" in p for p in value.parts) and (
                    not isinstance(value.parts[0], str) or value.parts[0].startswith(("/", "http")))
            self.paths[key] = found
        return self.paths[key]

    def _apart(self, f: File, node: Node | None, limit: int) -> Any:
        """Evaluate independently of the request being followed."""
        assume, work, bound = self.assume, self.work, self.work_limit
        self.assume, self.work, self.work_limit = {}, 0, limit
        value = self.evaluate(f, node, None)
        self.assume, self.work, self.work_limit = assume, work, bound
        return value

    def _constructions(self, f: File, constructor: Node) -> list[tuple[File, Node, Env | None]]:
        """Every ``new C(...)`` of the class a constructor belongs to."""
        cls = f.enclosing_class(constructor.start_byte)
        out: list[tuple[File, Node, Env | None]] = []
        for file in self.files:
            for node in file.found.get("new", ()):
                if not file.arguments(node):
                    continue
                made = self._new(file, node, None)
                if isinstance(made, Instance) and cls is not None and made.file is f and made.node.id == cls.id:
                    out.append((file, node, None))
        return out[:20]

    def _attributable(self, f: File, call: Node, name: str) -> bool:
        """A call to an unresolved ``x.name(...)`` or a name taken from ``{name: x}``."""
        callee = call.child_by_field_name("function")
        while callee.type in ("parenthesized_expression", "sequence_expression") and callee.named_children:
            callee = callee.named_children[-1]
        if callee.type == "member_expression":
            return f.text(callee.child_by_field_name("property")) == name
        if callee.type != "identifier":
            return False
        local = f.text(callee)
        scope = f.lookup_scope(local, callee.start_byte)
        return scope is not None and any(isinstance(kind, tuple) and kind and kind[-1] == name
                                         for _, kind, _v in f.names[scope].get(local, ()))

    def _known_as(self, f: File, node: Node) -> tuple[list[tuple[File, str, bool]], str]:
        """Names a function is called by: (file, name, must resolve exactly), and its property name."""
        names: list[tuple[File, str, bool]] = []
        prop, local = "", ""
        parent = node.parent
        if node.type.endswith("declaration"):
            local = f.text(node.child_by_field_name("name"))
        elif node.type == "method_definition":
            prop = f.key(node.child_by_field_name("name"))
        # useCallback(async e => ...), memo(...), (e => ...)
        while parent is not None and parent.type in ("arguments", "call_expression", "parenthesized_expression",
                                                     "await_expression", "sequence_expression"):
            parent = parent.parent
        if parent is not None and not local and not prop:
            if parent.type == "variable_declarator" and parent.child_by_field_name("name").type == "identifier":
                local = f.text(parent.child_by_field_name("name"))
            elif parent.type == "assignment_expression":
                left = parent.child_by_field_name("left")
                if left.type == "identifier":
                    local = f.text(left)
                elif left.type == "member_expression":
                    prop = f.text(left.child_by_field_name("property"))
            elif parent.type == "pair":
                prop = f.key(parent.child_by_field_name("key"))
                if prop == "value" and parent.parent is not None:  # Babel: createClass(X, [{key: "get", value: f}])
                    key = next((c.child_by_field_name("value") for c in parent.parent.named_children if c.type == "pair"
                                and f.key(c.child_by_field_name("key")) == "key"), None)
                    prop = f.key(key) if key is not None and key.type == "string" else prop
            elif parent.type in ("return_statement", "arrow_function"):
                # A function made by another one: const send = makeClient(options)
                scope = f.function_scope(f.scope_at(parent.start_byte if parent.type == "return_statement" else node.start_byte - 1))
                if scope >= 0 and f.scopes[scope].id != node.id:
                    for file, call, _ in self._callers((f.index, f.scopes[scope].id))[:30]:
                        holder = call.parent
                        while holder is not None and holder.type in ("await_expression", "parenthesized_expression"):
                            holder = holder.parent
                        kept = holder.child_by_field_name("name") or holder.child_by_field_name("left") or \
                            holder.child_by_field_name("key") or holder.child_by_field_name("property") if holder else None
                        if kept is not None and kept.type == "member_expression":
                            names += [(other, file.text(kept.child_by_field_name("property")), False) for other in self.files]
                        elif kept is not None and kept.type == "identifier":
                            names.append((file, file.text(kept), True))
                        elif kept is not None:
                            names += [(other, file.key(kept), False) for other in self.files]
            elif parent.type in ("field_definition", "public_field_definition"):
                prop = f.key(parent.child_by_field_name("property"))
        if local:
            names.append((f, local, True))
            for public, (kind, value) in self.exports[f.index].items():
                if kind == "name" and value == local:
                    names += [(file, alias, True) for file, alias in self.imports.get((f.index, public), ())]
                    names += [(file, public, True) for file in self.files if public in file.calls] if len(public) > 1 else []
            key = self._module_at(f, node.start_byte)
            for public, (file, value) in self.module_exports.get(key, {}).items() if key else ():
                if file is f and value.type == "identifier" and f.text(value) == local:
                    names += [(other, public, True) for other in self.files if public in other.calls]
            # const api = {login: e}  ->  api.login()
            for public in f.kept_as(local):
                names += [(file, public, False) for file in self.files if public in file.calls]
                names += [(file, alias, False) for file, alias in self.aliases.get(public, ())]
                prop = prop or public
        if prop == "constructor":
            return names, ""
        if prop and not local and not prop.isdigit():
            names += [(file, prop, False) for file in self.files if prop in file.calls]
            names += [(file, alias, False) for file, alias in self.aliases.get(prop, ())]
        loose = prop if len(prop) > 2 else ""
        return names, loose

    def _emit(self, method: Any, url: Any, body: Any, query: Any, kind: str, known: bool, origin: File,
              found: dict[tuple, Request]) -> None:
        methods = [o.literal for o in (method.options if isinstance(method, Choice) else (method,)) if isinstance(o, Text)]
        for verb in methods or ["GET"]:
            if not verb or not re.fullmatch(r"[A-Za-z]{2,7}", verb):
                continue
            for option in url.options if isinstance(url, Choice) else (url,):
                if not isinstance(option, Text) or not any(isinstance(p, str) for p in option.parts):
                    continue
                parts = tuple(Hole(p.name.rsplit(".", 1)[-1]) if isinstance(p, Sym) else p for p in option.parts)
                request = found.setdefault((verb.upper(), parts), Request(verb.upper(), Text(parts), origin.url))
                request.client = request.client or known or kind == "config"
                if isinstance(body, Record) and body.kind == "form":
                    request.form = True
                for name, value in self.fields(body).items():
                    request.body.setdefault(name, _plain(value))
                for name, value in self.fields(query).items():
                    request.query.setdefault(name, _plain(value))


# Too general to say which object they belong to.
_COMMON = {"request", "send", "call", "load", "save", "open", "close", "create", "update", "remove", "find", "list",
           "fetch", "query", "then", "apply", "bind", "push", "read", "write", "start", "stop", "init", "render", "catch",
           "forEach", "filter", "reduce", "includes", "toString", "resolve", "reject", "emit", "dispatch", "subscribe",
           "next", "error", "clear", "reset", "submit", "execute", "handler", "callback", "setup", "clone", "invoke"}


def _plain(value: Any) -> Any:
    """A literal, as JSON would hold it; None when it is only known at runtime."""
    literal = value.literal if isinstance(value, Text) else None
    if literal in ("true", "false"):
        return literal == "true"
    if literal is not None and re.fullmatch(r"-?\d{1,9}", literal):
        return int(literal)
    return literal
