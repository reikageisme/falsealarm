"""Reflected XSS is reported only when the page structure really changes."""

import asyncio
import html

import pytest

from falsealarm.core.injection.xss import detect_reflected_xss
from falsealarm.core.js_endpoints import safe_calls
from falsealarm.modules.crawl import changes_state, shape


def detect(render, content_type="text/html"):
    async def send(payload):
        return {"status": 200, "headers": {"Content-Type": content_type}, "body": render(payload), "error": None}
    return asyncio.run(detect_reflected_xss(send))


@pytest.mark.parametrize("context,render", [
    ("html", lambda v: f"<p>{v}</p>"),
    ("html", lambda v: f"<textarea>{v}</textarea>"),
    ("html", lambda v: f"<!-- {v} -->"),
    ("attribute", lambda v: f"<input value='{html.escape(v, quote=False)}'>"),
    ("url", lambda v: f'<a href="{html.escape(v)}">x</a>'),
    ("script", lambda v: f"<script>go('{v.replace('<', '')}')</script>"),
    ("script", lambda v: f"<script>x=`{v.replace('<', '')}`</script>"),
])
def test_vulnerable(context, render):
    result = detect(render)
    assert result is not None and result.context == context


@pytest.mark.parametrize("render", [
    lambda v: f"<p>{html.escape(v)}</p>",
    lambda v: f'<input value="{html.escape(v)}">',
    lambda v: f'<a href="/x?q={html.escape(v)}">x</a>',
    lambda v: '<script>go("{}")</script>'.format(v.replace("\\", "\\\\").replace('"', '\\"').replace("<", "\\u003c")),
    lambda v: '<script>go("{}")</script>'.format(html.escape(v)),
    lambda v: "<p>nothing reflected</p>",
])
def test_safe(render):
    assert detect(render) is None


def test_json_reflection_is_not_xss():
    assert detect(lambda v: f'{{"q":"{v}"}}', "application/json") is None


def test_state_changing_links_are_recognised():
    for url in ("/logout", "/user/sign-out", "/item?action=delete", "/account/delete/3", "/dang-xuat", "/xoa/1"):
        assert changes_state(f"https://a.test{url}"), url
    for url in ("/undeleted", "/cancellation-policy", "/payments-guide", "/news", "/item?id=3"):
        assert not changes_state(f"https://a.test{url}"), url


def test_shape_groups_pages_that_differ_only_in_data():
    assert shape("https://a.test/item/12?id=3&p=1") == shape("https://a.test/item/9?p=2&id=1")
    assert shape("https://a.test/item/12") != shape("https://a.test/user/12")


def test_only_safe_api_calls_become_targets():
    call = {"external": False, "body": [], "params": []}
    items = [{"api_calls": [
        {**call, "method": "GET", "url": "https://a.test/api/p/{param}"},
        {**call, "method": "GET", "url": "https://a.test/api/q", "params": ["q", "page"]},
        {**call, "method": "GET", "url": "https://a.test/api/me"},
        {**call, "method": "DELETE", "url": "https://a.test/api/x", "params": ["id"]},
        {**call, "method": "POST", "url": "https://a.test/api/orders", "body": ["item"]},
        {**call, "method": "POST", "url": "https://a.test/api/pay", "body": ["card"]},
        {**call, "method": "POST", "url": "https://a.test/api/login", "body": ["user", "password"], "login": True},
        {**call, "method": "GET", "url": "https://b.test/api", "params": ["q"], "external": True},
    ]}]

    def sent(**kwargs):
        return {(c["method"], c["url"].rsplit("/", 1)[1]) for c in safe_calls(items, **kwargs)}

    assert sent() == {("GET", "{param}"), ("GET", "q"), ("POST", "login")}
    assert sent(writes=True) == sent() | {("POST", "orders")}  # still no DELETE, and nothing that pays
