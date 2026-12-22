"""A deliberately vulnerable site (with safe twins) for end-to-end tests.

Run it by hand with `python -m tests.lab.app 8000`, bound to localhost only.
"""

from __future__ import annotations

import html
import json
import posixpath
import re
import sqlite3
import sys

from aiohttp import web

LINKS = [
    "/item?id=1", "/item?id=2", "/safe/item?id=1", "/search?q=book", "/safe/search?q=book", "/attr?name=a",
    "/script?v=a", "/json?q=a", "/hello?name=bob", "/go?next=/item", "/safe/go?next=/item", "/deep/1",
    "/logout", "/account/delete?id=1", "/contact", "/signin", "/safe/signin", "/files/logo.png",
    "/member?name=bob", "/file?name=docs/a.txt", "/safe/file?name=docs/a.txt", "/ping?host=localhost", "/safe/ping?host=localhost", "https://elsewhere.test/x?id=1",
]


def _page(body: str, title: str = "Lab", **kwargs) -> web.Response:
    return web.Response(text=f"<html><head><title>{title}</title></head><body>{body}</body></html>",
                        content_type="text/html", **kwargs)


def create_app() -> web.Application:
    db = sqlite3.connect(":memory:", check_same_thread=False)
    db.executescript("create table item(id integer, name text); insert into item values(1,'Clean Code'),(2,'SICP');"
                     "create table users(name text, pass text); insert into users values('admin','s3cret'),('bob','hunter2');")
    app = web.Application()
    app["hits"] = []  # every request the scanner sent, for assertions
    app["db"] = db

    @web.middleware
    async def record(request, handler):
        app["hits"].append((request.method, request.path_qs))
        return await handler(request)

    app.middlewares.append(record)
    q = lambda r, k: r.query.get(k, "")  # noqa: E731

    async def home(r):
        page = _page("".join(f'<a href="{u}">{i}</a> ' for i, u in enumerate(LINKS))
                     + '<form action="/search"><input name="q"><input type="submit"></form>'
                     + '<form action="https://elsewhere.test/subscribe"><input name="email"></form>')
        page.set_cookie("sessionid", "1")
        page.set_cookie("theme", "dark")
        return page

    async def robots(r):
        return web.Response(text="User-agent: *\nDisallow: /hidden\nDisallow: /logout\nDisallow: /*.php$\nSitemap: /map.xml\n")

    async def sitemap(r):
        return web.Response(text=f"<urlset><url><loc>http://{r.host}/safe/search?q=a&amp;page=1</loc></url>"
                                 "<url><loc>https://elsewhere.test/x</loc></url></urlset>", content_type="text/xml")

    async def hidden(r):  # only robots.txt names it
        return _page('<a href="/note?text=a">note</a>')

    async def note(r):
        return _page(f"<p>{q(r, 'text')}</p>")

    async def member(r):  # string context, errors hidden: only blind detection sees it
        try:
            rows = db.execute(f"select name from users where name = '{q(r, 'name')}'").fetchall()
        except (sqlite3.Error, sqlite3.Warning):
            rows = []
        return _page("<h1>Member</h1>" + ("<p>Active since 2020, 12 orders, verified account</p>" if rows else "Nobody"))

    async def file(r):
        # "/srv/app/" + name, resolved the way the operating system would.
        name = q(r, "name")
        if r.path.startswith("/safe") and (".." in name or name.startswith("/")):
            return _page("Bad name", status=400)
        path = posixpath.normpath(posixpath.join("/srv/app", name))
        if path == "/etc/passwd":
            return web.Response(text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/:/bin/false\n")
        return _page("A document" if path == "/srv/app/docs/a.txt" else "Not found")

    async def ping(r):  # stands in for sh -c "ping HOST": evaluates only echo with arithmetic
        host = q(r, "host")
        out = f"PING {html.escape(host)}"
        ran = re.search(r"[;|&\n]\s*echo (\w+)\$\(\((\d+)\*(\d+)\)\)(\w+)", host)
        if ran and not r.path.startswith("/safe"):
            out += f"\n{ran[1]}{int(ran[2]) * int(ran[3])}{ran[4]}"
        return _page(f"<pre>{out}</pre>")

    # -- a JSON API described by /openapi.json -------------------------------
    def api(data, status=200, request=None):
        headers = {}
        if request is not None and "Origin" in request.headers:
            headers = {"Access-Control-Allow-Origin": request.headers["Origin"], "Access-Control-Allow-Credentials": "true"}
        return web.json_response(data, status=status, headers=headers)

    async def openapi(r):
        login = {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Login"}}}}
        order = {"content": {"application/json": {"schema": {"properties": {"item": {}, "count": {}}}}}}
        return web.json_response({
            "openapi": "3.0.0", "info": {"title": "Lab API"}, "servers": [{"url": "/api"}],
            "components": {"schemas": {"Login": {"properties": {"username": {}, "password": {}}}}},
            "paths": {
                "/books": {"get": {}},
                "/books/{id}": {"get": {}, "delete": {}},
                "/safe/books/{id}": {"get": {}},
                "/login": {"post": {"requestBody": login}},
                "/safe/login": {"post": {"requestBody": login}},
                "/orders": {"post": {"requestBody": order}},
            }})

    async def books(r):
        return api([{"id": 1}], request=r)

    async def book(r):
        key, safe = r.match_info["id"], r.path.startswith("/api/safe")
        try:
            rows = db.execute("select name from item where id = ?" if safe else f"select name from item where id = {key}",
                              (key,) if safe else ()).fetchall()
        except (sqlite3.Error, sqlite3.Warning):
            return api({"error": "internal"}, 500)
        return api({"title": rows[0][0], "stock": 12, "store": "Main street"} if rows else {"message": "no such book"})

    async def api_login(r):
        try:
            data = await r.json()
            user, password = data.get("username"), data.get("password")
            if not isinstance(user, str) or not isinstance(password, str):
                return api({"message": "invalid input"}, 400)
            sql = "select name from users where name=? and pass=?"
            row = (db.execute(sql, (user, password)) if r.path.startswith("/api/safe") else
                   db.execute(f"select name from users where name='{user}' and pass='{password}'")).fetchone()
        except (sqlite3.Error, sqlite3.Warning, ValueError):
            row = None
        return api({"token": "abc"}) if row else api({"message": "invalid credentials"}, 401)

    async def ws_private(r):
        return web.Response(status=401)

    async def ws_chat(r):
        socket = web.WebSocketResponse()
        await socket.prepare(r)
        await socket.send_str("welcome")
        return socket

    async def item(r):
        try:
            rows = db.execute(f"select name from item where id = {q(r, 'id') or 0}").fetchall()
        except sqlite3.Error as e:
            return _page(f"SQLite error 1: {html.escape(str(e))} near \"x\": syntax error", status=500)
        return _page("<h1>Item</h1>" + ("".join(f"<p>{n} in stock at our main store</p>" for n, in rows) or "Nothing"))

    async def safe_item(r):
        rows = db.execute("select name from item where id = ?", (q(r, "id"),)).fetchall()
        return _page("".join(f"<p>{n}</p>" for n, in rows) or "Nothing")

    async def search(r):
        return _page(f"<p>Results for {q(r, 'q')}</p>")

    async def safe_search(r):
        return _page(f"<p>Results for {html.escape(q(r, 'q'))}</p><!-- {html.escape(q(r, 'q'))} -->")

    async def attr(r):  # < > are escaped, quotes are not
        value = q(r, "name").replace("<", "&lt;").replace(">", "&gt;")
        return _page(f'<input type="text" value="{value}">')

    async def script(r):  # tags stripped, but the value lands in a JS string
        value = re.sub(r"[<>]", "", q(r, "v"))
        return _page(f'<script>var view = "{value}";</script>')

    async def as_json(r):  # reflected raw, but not rendered as HTML
        return web.Response(text=json.dumps({"q": q(r, "q")}), content_type="application/json")

    async def hello(r):
        rendered = re.sub(r"\{\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}", lambda m: str(int(m[1]) * int(m[2])), q(r, "name"))
        return _page(f"Hello {html.escape(rendered)}")

    async def go(r):
        return web.Response(status=302, headers={"Location": re.sub(r"[\r\n\0]", "", q(r, "next")) or "/"})

    async def safe_go(r):
        target = q(r, "next")
        ok = target.startswith("/") and not target.startswith(("//", "/\\"))
        return web.Response(status=302, headers={"Location": target if ok else "/"})

    async def deep(r):
        n = int(r.match_info["n"])
        return _page(f'<a href="/deep/{n + 1}">next</a>' + ('<a href="/buried?id=1">x</a>' if n == 2 else ""))

    async def contact(r):
        return _page('<form method="post" action="/contact/send"><input name="email"><textarea name="msg"></textarea></form>')

    async def signin(r):
        safe = r.path.startswith("/safe")
        if r.method == "GET":
            return _page(f'<form method="post" action="{r.path}"><input name="username">'
                         '<input type="password" name="password"></form>')
        form = await r.post()
        user, password = str(form.get("username", "")), str(form.get("password", ""))
        try:
            if safe:
                row = db.execute("select name from users where name=? and pass=?", (user, password)).fetchone()
            else:
                row = db.execute(f"select name from users where name='{user}' and pass='{password}'").fetchone()
        except (sqlite3.Error, sqlite3.Warning):
            row = None  # no error is shown: only the bypass gives it away
        if row:
            return web.Response(status=302, headers={"Location": "/"})
        return _page("Login failed: invalid username or password")

    async def ok(r):
        return _page("ok")

    app.add_routes([
        web.get("/robots.txt", robots), web.get("/map.xml", sitemap), web.get("/hidden", hidden),
        web.get("/note", note), web.get("/member", member), web.get("/file", file), web.get("/safe/file", file),
        web.get("/ping", ping), web.get("/safe/ping", ping), web.get("/openapi.json", openapi),
        web.get("/api/books", books), web.get("/api/books/{id}", book), web.get("/api/safe/books/{id}", book),
        web.post("/api/login", api_login), web.post("/api/safe/login", api_login), web.post("/api/orders", ok),
        web.delete("/api/books/{id}", ok), web.get("/ws", ws_private), web.get("/chat", ws_chat),
        web.get("/", home), web.get("/item", item), web.get("/buried", item), web.get("/safe/item", safe_item),
        web.get("/search", search), web.get("/safe/search", safe_search), web.get("/attr", attr),
        web.get("/script", script), web.get("/json", as_json), web.get("/hello", hello), web.get("/go", go),
        web.get("/safe/go", safe_go), web.get(r"/deep/{n:\d+}", deep), web.get("/contact", contact),
        web.get("/signin", signin), web.post("/signin", signin), web.get("/safe/signin", signin),
        web.post("/safe/signin", signin),
        web.post("/contact/send", ok), web.get("/logout", ok), web.get("/account/delete", ok),
    ])
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8000)
