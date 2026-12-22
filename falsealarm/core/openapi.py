"""Read the endpoints out of an OpenAPI 3 or Swagger 2 document."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import urljoin, urlparse

import yaml

from falsealarm.core.js_endpoints import PARAM, ApiCall, same_site

METHODS = ("get", "post", "put", "patch", "delete")


def load_spec(text: str) -> dict | None:
    """The parsed document, or None when *text* is not an API description."""
    try:
        doc = json.loads(text)
    except ValueError:
        if not re.search(r"^['\"]?(?:openapi|swagger)['\"]?\s*:", text, re.M):
            return None
        try:
            doc = yaml.safe_load(text)
        except (yaml.YAMLError, RecursionError):
            return None
    if isinstance(doc, dict) and (doc.get("openapi") or doc.get("swagger")) and isinstance(doc.get("paths"), dict):
        return doc
    return None


def api_calls(doc: dict, source: str, target: str) -> list[dict]:
    """Every operation, in the format js_analysis uses for API calls."""
    base = _base_url(doc, source)
    calls = []
    for path, operations in doc["paths"].items():
        if not isinstance(operations, dict):
            continue
        url = base.rstrip("/") + "/" + re.sub(r"\{[^{}/]*\}", PARAM, str(path)).lstrip("/")
        shared = operations.get("parameters") or []
        for method in METHODS:
            operation = operations.get(method)
            if not isinstance(operation, dict):
                continue
            query, body, form = [], [], False
            for parameter in [*shared, *(operation.get("parameters") or [])]:
                parameter = _resolve(doc, parameter)
                if parameter.get("in") == "query":
                    query.append(str(parameter.get("name")))
                elif parameter.get("in") == "formData":
                    body.append(str(parameter.get("name")))
                    form = True
                elif parameter.get("in") == "body":
                    body += _fields(doc, parameter.get("schema"))
            content = _resolve(doc, operation.get("requestBody")).get("content") or {}
            if content:
                kind = next((k for k in content if "json" in k), next(iter(content)))
                form = "json" not in kind
                body += _fields(doc, _resolve(doc, content[kind]).get("schema"))
            call = ApiCall(method.upper(), url, list(dict.fromkeys(body)), list(dict.fromkeys(query)),
                           external=not same_site(url, target)).to_dict()
            if form:
                call["form"] = True
            calls.append(call)
    return calls


def _base_url(doc: dict, source: str) -> str:
    servers = doc.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        url = str(servers[0].get("url") or "/")
        for name, variable in (servers[0].get("variables") or {}).items():
            url = url.replace("{%s}" % name, str((variable or {}).get("default", "")))
        return urljoin(source, url)
    if doc.get("swagger"):
        origin = urlparse(source)
        host = str(doc.get("host") or origin.netloc)
        schemes = doc.get("schemes") or [origin.scheme]
        scheme = origin.scheme if origin.scheme in schemes else schemes[0]
        return f"{scheme}://{host}{doc.get('basePath') or ''}"
    return urljoin(source, "/")


def _resolve(doc: dict, node: Any) -> dict:
    for _ in range(10):  # a $ref may point to another $ref, or to itself
        if not isinstance(node, dict):
            return {}
        ref = node.get("$ref")
        if not isinstance(ref, str) or not ref.startswith("#/"):
            return node
        node = doc
        for key in ref[2:].split("/"):
            node = node.get(key.replace("~1", "/").replace("~0", "~")) if isinstance(node, dict) else None
    return {}


def _fields(doc: dict, schema: Any, depth: int = 0) -> list[str]:
    schema = _resolve(doc, schema)
    names = [str(n) for n in schema.get("properties") or {}]
    if depth < 5:
        for key in ("allOf", "oneOf", "anyOf"):
            for part in schema.get(key) or []:
                names += _fields(doc, part, depth + 1)
    return names
