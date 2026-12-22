"""API extraction from minified bundles (snippets are real bundler output)."""

import asyncio
from types import SimpleNamespace

import pytest

from falsealarm.core.js_endpoints import chunk_urls, collect_api_calls, extract, same_site
from falsealarm.modules.js_analysis import JSAnalysisModule

SITE = "https://spa.test"
MAIN = f"{SITE}/assets/index-a.js"
CHUNK = f"{SITE}/assets/Admin-b.js"

# Vite 8 emits every string as a template literal.
VITE = (
    "var tp=$f.create({baseURL:`https://api.spa.test/v1`,timeout:1e4});"
    "var np=(e,t)=>tp.post(`/auth/login`,{email:e,password:t}),ip=e=>tp.get(`/problems/${e}`),"
    "ap=e=>tp.get(`/problems`,{params:{q:e,page:1}}),sp=`/backend`,"
    "cp=(e,t)=>fetch(`${sp}/submissions/${e}`,{method:`POST`,body:JSON.stringify({code:t,language:`cpp`})}),"
    "lp=()=>fetch(sp+`/news?limit=10`);import(`./Admin-b.js`);export{tp as n,$f as r}"
)
ADMIN = (
    "import{n,r}from\"./index-a.js\";n.get(`/admin/stats`),"
    "r({method:`put`,url:`/api/admin/settings`,data:{theme:`x`}})"
)


def calls_of(*files, target=SITE):
    found, _ = extract(files, target)
    return {(c.method, c.url): c for calls in found.values() for c in calls}


def test_vite_bundle_with_base_url_and_lazy_chunk():
    calls = calls_of((MAIN, VITE), (CHUNK, ADMIN))
    assert set(calls) == {
        ("POST", "https://api.spa.test/v1/auth/login"),
        ("GET", "https://api.spa.test/v1/problems/{param}"),
        ("GET", "https://api.spa.test/v1/problems"),
        ("POST", "https://spa.test/backend/submissions/{param}"),
        ("GET", "https://spa.test/backend/news?limit=10"),
        ("GET", "https://api.spa.test/v1/admin/stats"),  # client imported under another name
        ("PUT", "https://spa.test/api/admin/settings"),  # plain axios: no base URL
    }
    login = calls["POST", "https://api.spa.test/v1/auth/login"]
    assert login.body == ["email", "password"] and login.is_login
    assert calls["GET", "https://api.spa.test/v1/problems"].params == ["q", "page"]
    assert calls["POST", "https://spa.test/backend/submissions/{param}"].body == ["code", "language"]


@pytest.mark.parametrize("code,expected", [
    ('var b="/api";b="x";a.post("/api/login",{user:u,pass:p})', ("POST", f"{SITE}/api/login")),
    ('fetch("/problems/".concat(e,"/tests"))', ("GET", f"{SITE}/problems/{{param}}/tests")),
    ('x.open("DELETE","/api/item")', ("DELETE", f"{SITE}/api/item")),
    ('$.ajax({url:"/api/save",type:"POST",data:{a:1}})', ("POST", f"{SITE}/api/save")),
    ('new WebSocket("wss://spa.test/live")', ("WS", "wss://spa.test/live")),
    ('d.defaults.baseURL="/api/v2";d.get("/me")', ("GET", f"{SITE}/api/v2/me")),
])
def test_other_call_styles(code, expected):
    assert expected in calls_of((MAIN, code))


def test_library_internals_are_not_reported():
    code = ('var c=q.create({baseURL:"/api"});h.get("content-type");m.delete("Authorization");'
            'fetch(e);s.get("/logo.png");var u="https://react.dev/errors/"+e;fetch(u)')
    assert calls_of((MAIN, code)) == {}


def test_register_is_not_login_and_foreign_api_is_flagged():
    calls = calls_of((MAIN, 'fetch("https://b.onrender.com/api/register",{method:"POST",body:JSON.stringify({password:p})})'))
    call = calls["POST", "https://b.onrender.com/api/register"]
    assert call.external and not call.is_login


def test_unterminated_input_does_not_hang_or_raise():
    for code in ('a.post("/x",{b:{', "fetch(`${", 'fetch("/a"+', "a.get(((", "x.create({baseURL:"):
        calls_of((MAIN, code))


def test_same_site_knows_vietnamese_suffixes():
    assert same_site("https://api.example.io.vn/x", "https://example.io.vn")
    assert not same_site("https://other.io.vn/x", "https://example.io.vn")
    assert not same_site("https://b.id.vn", "https://a.id.vn")


def test_chunk_discovery():
    assert chunk_urls(MAIN, VITE) == [CHUNK]
    webpack = ('n.p="/static/js/",n.u=e=>(e===780?"judge":e)+"."+{53:"843c",780:"a8b1"}[e]+".chunk.js",0;'
               "n.e(53).then(1),n.e(780).then(2)")
    assert chunk_urls(MAIN, webpack) == [f"{SITE}/static/js/53.843c.chunk.js", f"{SITE}/static/js/judge.a8b1.chunk.js"]
    assert chunk_urls(MAIN, 'n.u=e=>e+".a1.chunk.js",0;n.e(327)') == [f"{SITE}/327.a1.chunk.js"]


class _Engine:
    pages = {SITE: '<script type="module" src="/assets/index-a.js"></script><script src="https://cdn.test/x.js"></script>',
             MAIN: VITE + ";import(`./gone.js`)", CHUNK: ADMIN}

    def __init__(self):
        self.requested = []

    async def get(self, url, **_):
        self.requested.append(url)
        # like a real SPA host, unknown paths return the HTML shell
        return {"status": 200, "body": self.pages.get(url, "<!doctype html>"), "headers": {}, "error": None}


class _Log:
    def __getattr__(self, _):
        return lambda *a, **k: None


def test_module_follows_chunks_and_never_calls_the_api():
    engine = _Engine()
    module = JSAnalysisModule(engine, None, SimpleNamespace(include_third_party_js=False), _Log())
    result = asyncio.run(module.run(SITE))
    assert set(engine.requested) == {SITE, MAIN, CHUNK, f"{SITE}/assets/gone.js"}
    assert result.stats["js_files_analyzed"] == 2 and result.stats["api_calls"] == 7
    merged = collect_api_calls(result.data)
    assert merged[0]["login"] and merged[0]["url"].endswith("/auth/login")
    assert not any("cdn.test" in e for item in result.data for e in item["endpoints"])
