"""
How much of a real application's API is read from its JavaScript?

    python -m tests.benchmark.js_endpoints            # all of them, about 5 minutes
    python -m tests.benchmark.js_endpoints n8n bull   # some

Downloads published npm packages that contain both the built front end and the
server, reads the server's routes from its source and compares them with what the
scanner finds in the front end. The packages are read as text and never run.

"found" counts server routes whose method and full path came out right. 100% is
not possible: a front end does not call every route its server has. "other" are
calls that match no route in the parsed server files; some are mistakes, some are
routes registered in ways this script does not understand.
"""

from __future__ import annotations

import io
import re
import sys
import tarfile
import time
import urllib.request
from pathlib import Path

from falsealarm.core.js_endpoints import PARAM, extract

CACHE = Path.home() / ".cache" / "falsealarm-benchmark"
VERBS = "get|post|put|patch|delete|all|search"
APPS = {  # name: (front end package, folder, server package)
    "bull": ("@bull-board/ui@9.15.0", "dist", "@bull-board/api@9.15.0"),
    "directus": ("@directus/app@19.3.0", "dist", "@directus/api@latest"),
    "flowise": ("flowise-ui@3.1.4", "build", "flowise@3.1.4"),
    "homebridge": ("homebridge-config-ui-x@5.31.0", "public", "homebridge-config-ui-x@5.31.0"),
    "n8n": ("n8n-editor-ui@3.7.2", "dist", "n8n@latest"),
    "unleash": ("unleash-server@8.4.0", "frontend/build", "unleash-server@8.4.0"),
}


def package(spec: str) -> Path:
    name, version = spec.rsplit("@", 1)
    folder = CACHE / spec.replace("/", "_")
    if not folder.exists():
        import json

        with urllib.request.urlopen(f"https://registry.npmjs.org/{name.replace('/', '%2f')}/{version}") as r:
            url = json.load(r)["dist"]["tarball"]
        with urllib.request.urlopen(url) as r, tarfile.open(fileobj=io.BytesIO(r.read()), mode="r:gz") as tar:
            for member in tar:
                path = Path(member.name)
                if member.isfile() and path.suffix in (".js", ".mjs") and ".." not in path.parts and not path.is_absolute():
                    target = folder / Path(*path.parts[1:])
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_bytes(tar.extractfile(member).read())  # type: ignore[union-attr]
    return folder


def join(*parts: str) -> str:
    return "/" + "/".join(p.strip("/") for p in parts if p.strip("/"))


def express(code: str) -> list[tuple[str, str]]:
    return [(m, p) for m, arg in re.findall(rf"[rR]outer\.({VERBS})\(\s*(\[[^\]]*\]|['\"`][^'\"`]*['\"`])", code)
            for p in re.findall(r"['\"`]([^'\"`]*)['\"`]", arg)]


def decorated(root: Path, controller: str, prefix: str) -> list[tuple[str, str]]:
    routes = []
    for file in root.rglob("*controller*.js"):
        code = file.read_text("utf-8", "replace")
        declared = re.search(controller, code, re.M)
        if declared:
            base = re.search(r"['\"`]([^'\"`]*)['\"`]", declared.group(1))
            for method, args in re.findall(r"(?:\.|^\s*)(Get|Post|Put|Patch|Delete|Head)\)?\(([^)]*)\)", code, re.M):
                path = re.search(r"['\"`]([^'\"`]*)['\"`]", args)
                routes.append((method, join(prefix, base.group(1) if base else "", path.group(1) if path else "")))
    return routes


def server_routes(name: str, root: Path) -> set[tuple[str, str]]:
    routes: list[tuple[str, str]] = []
    if name == "flowise":
        index = (root / "dist/routes/index.js").read_text()
        files = dict(re.findall(r"const (\w+) = __importDefault\(require\(\"(\.[^\"]+)\"\)\)", index))
        for path, var in re.findall(r"router\.use\('([^']+)',.*?(\w+)\.default\)", index):
            file = (root / "dist/routes" / files[var]).resolve()
            file = file / "index.js" if file.is_dir() else Path(f"{file}.js")
            routes += [(m, join("/api/v1", path, p)) for m, p in express(file.read_text())]
    elif name == "n8n":
        routes = decorated(root / "dist", r"(?:Rest|Root)[A-Za-z]*Controller\)\(([^)]*)\)", "/rest")
    elif name == "homebridge":
        routes = decorated(root / "dist", r"^\s*Controller\(([^)]*)\)", "/api")
    elif name == "directus":
        app = (root / "dist/app.js").read_text()
        files = dict(re.findall(r"import ([\w$]+)(?:, \{[^}]*\})? from \"(\./controllers/[^\"]+)\"", app))
        for path, var in re.findall(r"app\.use\([\"'`]([^\"'`]+)[\"'`],\s*([\w$]+)\)", app):
            if var in files:
                routes += [(m, join(path, p)) for m, p in express((root / "dist" / files[var]).read_text())]
    elif name == "bull":
        code = (root / "dist/routes.js").read_text()
        for methods, paths in re.findall(r"method: (\[[^\]]*\]|'\w+'),\s*route: (\[[^\]]*\]|'[^']*')", code):
            routes += [(m, p) for m in re.findall(r"'(\w+)'", methods) for p in re.findall(r"'([^']*)'", paths)]
    elif name == "unleash":
        routes = _unleash(root / "dist/lib")
    return {(m.upper(), p) for m, p in routes}


def _unleash(lib: Path) -> list[tuple[str, str]]:
    classes = {}
    for file in lib.rglob("*.js"):
        code = file.read_text("utf-8", "replace")
        for m in re.finditer(r"class (\w+) extends Controller", code):
            classes[m.group(1)] = (file, code)
    routes: list[tuple[str, str]] = []

    def walk(name: str, prefix: str, depth: int = 0) -> None:
        if name not in classes or depth > 4:
            return
        code = classes[name][1]
        constants = dict(re.findall(r"(?:const|static|let) (\w+) = [`'\"]([^`'\"]*)[`'\"]", code))
        imports = dict(re.findall(r"import (\w+) from '([^']+)'", code))

        def value(raw: str) -> str | None:
            raw = raw.strip()
            text = raw[1:-1] if raw[0] in "'`\"" else "" if raw == "prefix" else constants.get(raw.split(".")[-1])
            return None if text is None else re.sub(r"\$\{(\w+)\}", lambda m: constants.get(m.group(1), ":x"), text)

        for method, path in re.findall(r"method: '(\w+)',\s*path: ([^,\n]+)", code):
            if (text := value(path)) is not None:
                routes.append((method, join(prefix, text)))
        for method, path in re.findall(rf"this\.({VERBS})\((['\"`][^'\"`]*['\"`])", code):
            routes.append((method, join(prefix, value(path) or "")))
        for path, child in re.findall(r"(?:this\.use|this\.app\.use)\((['\"`][^'\"`]*['\"`]|\w+),\s*(?:\w+,\s*)?new (\w+)\(", code):
            if child not in classes and child in imports:
                child = next((c for c, (f, _) in classes.items() if f.stem == Path(imports[child]).stem), child)
            walk(child, join(prefix, value(path) or ""), depth + 1)

    for name, (file, _) in list(classes.items()):
        if file == lib / "routes/index.js":
            walk(name, "")
    return routes


def pattern(route: str) -> re.Pattern:
    parts = []
    for part in route.strip("/").split("/"):
        if part.startswith("*"):
            return re.compile("/".join(parts) + r"(?:/.*)?")
        part = re.sub(r"\([^)]*\)", "", part)
        parts.append(r"[^/]+" if part.startswith((":", "{")) else re.escape(part))
    return re.compile("/".join(parts))


def main(names: list[str]) -> None:
    total = [0, 0, 0]
    for name in names or list(APPS):
        front, folder, server = APPS[name]
        root = package(front) / folder
        site = f"https://{name}.test"
        files = [(f"{site}/{p.relative_to(root).as_posix()}", p.read_text("utf-8", "replace"))
                 for p in sorted(root.rglob("*.*js")) if "monaco" not in p.parts]
        start = time.monotonic()
        calls, _ = extract(files, f"{site}/")
        took = time.monotonic() - start
        routes = [(m, p, pattern(p)) for m, p in server_routes(name, package(server))]
        found, other = set(), 0
        for method, url in {(c.method, c.url) for group in calls.values() for c in group if not c.external}:
            path = url[len(site):].split("?")[0].strip("/").replace(PARAM, "\1")
            hits = [r for r in routes if r[0] in (method, "ALL") and r[2].fullmatch(path)]
            if hits:
                found.add(max(hits, key=lambda r: sum(not s.startswith((":", "{")) for s in r[1].split("/")))[:2])
            else:
                other += 1
        size = sum(len(code) for _, code in files) / 1e6
        print(f"{name:11} found {len(found):4} of {len(routes):4} server routes   other {other:4}   "
              f"{len(files):4} files, {size:5.1f} MB, {took:4.0f} s", flush=True)
        total = [total[0] + len(found), total[1] + len(routes), total[2] + other]
    print(f"{'total':11} found {total[0]:4} of {total[1]:4} server routes   other {total[2]:4}")


if __name__ == "__main__":
    main(sys.argv[1:])
