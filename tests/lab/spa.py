"""
A single-page app whose API has access-control bugs, next to safe look-alikes.

    python -m tests.lab.spa 8001

The page is empty HTML; everything is in the JavaScript, split and minified the
way bundlers do it. Accounts: "Cookie: sid=alice" (admin) and "Cookie: sid=bob".
"""

import sys

from aiohttp import web

MAIN = (
    'const cfg={api:{base:"/api/v1"}};'
    "class Http{constructor(e){this.base=e.base}"
    'async request(e,t,n){const r={method:e,headers:{"Content-Type":"application/json"}};'
    "n&&(r.body=JSON.stringify(n));return(await fetch(this.base+t,r)).json()}"
    'get(e){return this.request("GET",e)}post(e,t){return this.request("POST",e,t)}'
    'del(e){return this.request("DELETE",e)}}'
    "const h=new Http(cfg.api);"
    'const s={me:()=>h.get("/me"),login:e=>h.post("/login",{username:e.user,password:e.pass}),settings:()=>h.get("/settings")};'
    'const o=()=>import("./assets/account-b2.js");export{h as a,s as b,o as c};'
)
ACCOUNT = (
    'import{a as t}from"../main-a1.js";'
    "const n=e=>t.get(`/orders/${e}`),r=e=>t.get(`/invoices/${e}`),a=e=>t.get(`/products/${e}`),u=e=>t.get(`/users/${e}`);"
    'const api={orders:()=>t.get("/orders"),invoices:()=>t.get("/invoices"),products:()=>t.get("/products"),'
    'team:()=>t.get("/team"),customers:()=>t.get("/customers"),stats:()=>t.get("/admin/stats"),logs:()=>t.get("/admin/logs"),'
    'legacy:()=>t.get("/legacy"),create:e=>t.post("/orders",{item:e.item,count:1}),drop:e=>t.del(`/orders/${e}`),'
    'out:()=>t.get("/logout")};export{n,r,a,u,api};'
)
ORDERS = {"1001": "alice", "1002": "alice", "2001": "bob"}
USERS = {"alice": {"id": "u-a", "name": "Alice", "email": "alice@shop.test", "phone": "0900000001"},
         "bob": {"id": "u-b", "name": "Bob", "email": "bob@shop.test", "phone": "0900000002"}}


def create_app() -> web.Application:
    hits: list[tuple[str, str]] = []

    def who(r):
        name = r.cookies.get("sid", "")
        return name if name in USERS else ""

    def deny(status=401):
        return web.json_response({"message": "please sign in" if status == 401 else "not yours"}, status=status)

    def private(handler):
        async def wrapped(r):
            return handler(r, who(r)) if who(r) else deny()
        return wrapped

    def ok(data):
        return web.json_response(data)

    def order(key):
        return {"id": key, "total": int(key), "note": f"order {key}", "ship_to": {"address": f"{key} Main street"}}

    def orders(r, me):
        return ok({"data": [{"id": k, "total": int(k)} for k, owner in ORDERS.items() if owner == me], "total": 2})

    def one_order(r, me):  # any account may read any order
        key = r.match_info["id"]
        return ok(order(key)) if key in ORDERS else web.json_response({"message": "no order"}, status=404)

    def invoices(r, me):
        return ok([{"id": f"i{k}", "orderId": k} for k, owner in ORDERS.items() if owner == me])

    def one_invoice(r, me):
        key = r.match_info["id"][1:]
        return ok({"id": f"i{key}", "address": "Main street"}) if ORDERS.get(key) == me else deny(403)

    async def products(r):
        return ok([{"id": 1, "title": "Lamp"}, {"id": 2, "title": "Chair"}])

    async def product(r):
        return ok({"id": 1, "title": "Lamp", "price": 12}) if r.match_info["id"] == "1" else deny(404)

    async def customers(r):  # the page asks for a login, the API does not
        return ok({"items": [{"id": n, "email": u["email"], "phone": u["phone"]} for n, u in USERS.items()]})

    async def settings(r):  # public, although some names sound alarming
        return ok({"passwordMinLength": 8, "passwordLogin": True, "csrfToken": "a8f5f167f44f4964e6c998dee827110c",
                   "supportEmail": "help@shop.test", "apiKeyRequired": "no"})

    async def legacy(r):  # refuses with status 200
        return ok({"error": "login required", "email": "x@y.test"})

    async def login(r):
        data = await r.json()
        good = isinstance(data, dict) and data.get("username") in USERS and data.get("password") == "right"
        return ok({"token": "t"}) if good else deny()

    async def write(r):
        return ok({"done": True})

    async def page(r):
        return web.Response(text='<!doctype html><div id=app></div><script type="module" src="/main-a1.js"></script>',
                            content_type="text/html")

    def script(code):
        async def handler(r):
            return web.Response(text=code, content_type="text/javascript")
        return handler

    @web.middleware
    async def log(r, handler):
        hits.append((r.method, r.path))
        return await handler(r)

    app = web.Application(middlewares=[log])
    app["hits"] = hits
    api = "/api/v1"
    app.add_routes([
        web.get("/main-a1.js", script(MAIN)), web.get("/assets/account-b2.js", script(ACCOUNT)),
        web.get(f"{api}/me", private(lambda r, me: ok(USERS[me]))),
        web.get(f"{api}/orders", private(orders)), web.get(api + "/orders/{id}", private(one_order)),
        web.get(f"{api}/invoices", private(invoices)), web.get(api + "/invoices/{id}", private(one_invoice)),
        web.get(f"{api}/products", products), web.get(api + "/products/{id}", product),
        web.get(api + "/users/{id}", private(lambda r, me: ok({"id": r.match_info["id"], "name": "Alice"}))),
        web.get(f"{api}/team", private(lambda r, me: ok([{"id": 7, "title": "Sales"}]))),
        web.get(f"{api}/customers", customers), web.get(f"{api}/settings", settings), web.get(f"{api}/legacy", legacy),
        web.get(f"{api}/admin/stats", private(lambda r, me: ok({"orders": 3, "revenue": 4004}))),
        web.get(f"{api}/admin/logs", private(lambda r, me: ok({"lines": ["x"]}) if me == "alice" else deny(403))),
        web.post(f"{api}/login", login), web.post(f"{api}/orders", write), web.delete(api + "/orders/{id}", write),
        web.get(f"{api}/logout", write), web.get("/{x:.*}", page),
    ])
    return app


if __name__ == "__main__":
    web.run_app(create_app(), host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 8001)
