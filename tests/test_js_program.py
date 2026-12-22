"""Ways real applications wrap their API calls; each was found in a published product's bundle."""

import time

import pytest

from falsealarm.core.js_endpoints import chunk_urls, extract

SITE = "https://app.test/"


def calls(*codes, names=None):
    files = [(f"{SITE}{(names or 'abcdef')[i]}.js", code) for i, code in enumerate(codes)]
    found, _ = extract(files, SITE)
    return {f"{c.method} {c.url.replace(SITE, '/')}": c for group in found.values() for c in group}


def test_function_that_adds_the_method_and_base():
    found = calls("const b='/api/v1';async function q(e,t,n){return fetch(b+t,{method:e,body:JSON.stringify(n)})}"
                  "const u=e=>q('GET',`/users/${e}`),s=(e,t)=>q('POST','/users',{name:e,role:t});")
    assert set(found) == {"GET /api/v1/users/{param}", "POST /api/v1/users"}
    assert found["POST /api/v1/users"].body == ["name", "role"]


def test_wrapper_imported_under_another_name():
    found = calls("const r=(e,t)=>fetch(`/api${e}`,t);export{r as t};",
                  "import{t as n}from'./a.js';n('/orders');n(`/orders/${x}`,{method:`DELETE`});")
    assert set(found) == {"GET /api/orders", "DELETE /api/orders/{param}"}


def test_client_class_with_its_base_from_the_constructor():
    found = calls("class A{constructor(e){this.axios=ax.create({baseURL:`${e.basePath}/api`})}"
                  "getQueue(e){return this.axios.get(`/queues/${e}`)}}new A({basePath:''});")
    assert set(found) == {"GET /api/queues/{param}"}


def test_angular_injected_service():
    found = calls("var env={api:{base:'/api'}};let S=(()=>{class e{$http=g(H);get(t){return this.$http.get(`${env.api.base}${t}`)}"
                  "put(t,n){return this.$http.put(`${env.api.base}${t}`,n)}}return e})();"
                  "class P{$api=g(S);load(){this.$api.get('/status');this.$api.put('/settings',{theme:'dark'})}}")
    assert set(found) == {"GET /api/status", "PUT /api/settings"}
    assert found["PUT /api/settings"].samples == {"theme": "dark"}


def test_react_hook_that_returns_functions():
    hook = ("var u=e=>['',...e].join('/').replace(/\\/+/g,'/');"
            "export const h=()=>{const s=(0,R.useCallback)((e,t)=>({caller:()=>fetch(u([e]),{...d,...t})}),[]);"
            "return{makeRequest:m,createRequest:s}};")
    page = ("import{h as l}from'./a.js';const P=()=>{let{createRequest:t}=l();"
            "return{add:e=>t(`api/admin/projects/${e}/tokens`,{method:'POST',body:JSON.stringify({type:'client'})})}};")
    assert set(calls(hook, page)) == {"POST /api/admin/projects/{param}/tokens"}


def test_swr_fetcher():
    assert set(calls("const f=async e=>(await fetch(e)).json();const U=()=>S('/api/me',f);")) == {"GET /api/me"}


def test_vue_store_holds_the_base():
    store = ("const nR=D('root',()=>{const e=W({baseUrl:window.BASE,rest:q('rest')??'rest'}),y=H(()=>`${e.value.baseUrl}${e.value.rest}`);"
             "return{ctx:H(()=>({baseUrl:y.value}))}});"
             "async function x(e,t,n,r){let c={method:t,url:n,baseURL:e.baseUrl};c.data=r;return ax.request(c)}export{nR as r,x};")
    page = "import{r,x}from'./a.js';const t=r();const rn=(e,n)=>x(e,'PATCH',`/workflows/${n}`,{name:1});rn(t.ctx,id);"
    found = calls(store, page)
    assert set(found) == {"PATCH /rest/workflows/{param}"} and found["PATCH /rest/workflows/{param}"].body == ["name"]


def test_generated_sdk():
    code = ("class C{constructor(){this.request=s=>aw(this,void 0,void 0,function*(){var{path:c,query:l,body:d}=s,"
            "p=rest(s,['path','query','body']);return this.instance.request(Object.assign(Object.assign({},p),"
            "{params:l,data:d,url:c}))}),this.instance=nr.create({baseURL:''})}}"
            "class Api extends C{constructor(){super(...arguments),this.auth={me:(t={})=>this.request(Object.assign("
            "{path:'/api/v1/me',method:'GET'},t)),up:(e,t={})=>this.request(Object.assign({path:`/api/v1/users/${e}`,"
            "method:'PATCH',body:{email:1}},t))}}}")
    found = calls(code)
    assert set(found) == {"GET /api/v1/me", "PATCH /api/v1/users/{param}"}
    assert found["PATCH /api/v1/users/{param}"].body == ["email"]


def test_webpack_modules_and_babel_classes():
    code = ('(self.wp=self.wp||[]).push([[1],{10:(e,t,r)=>{r.d(t,{Z:()=>o});function n(){}'
            'var i=function(){return c(n,[{key:"request",value:function(e){var t=arguments.length>1&&void 0!==arguments[1]?'
            'arguments[1]:"GET";return new Promise((function(n){fetch(e,s({method:t},{}))}))}}]),n}();const o=new i},'
            '20:(e,t,r)=>{var c=r(10),a=function(e){return"".concat(cfg.base,"-/data/").concat(e)};'
            'c.Z.request(a("packages"),"GET");c.Z.request(a("readme/".concat(x)))}}]);')
    assert set(calls(code)) == {"GET /-/data/packages", "GET /-/data/readme/{param}"}


def test_function_made_by_another_function():
    code = ("class K{constructor(e){this.fetch_=this.init(e)}init(e){return(t,n)=>fetch(new URL(t,e.url),n)}"
            "fetch(e,t){return this.fetch_(e,t)}}class Pr{constructor(e){this.client=e}"
            "list(){return this.client.fetch('/admin/products')}}new Pr(new K({url:'/'}));")
    assert set(calls(code)) == {"GET /admin/products"}


def test_fields_added_to_form_data():
    found = calls("const up=f=>{const d=new FormData;d.append('file',f);d.append('kind','avatar');"
                  "return fetch('/api/upload',{method:'POST',body:d})}")
    call = found["POST /api/upload"]
    assert call.form and call.body == ["file", "kind"] and call.samples == {"kind": "avatar"}


def test_method_and_path_that_depend_on_a_condition():
    assert set(calls("const s=e=>fetch(e.id?`/api/tags/${e.id}`:'/api/tags',{method:e.id?'PUT':'POST'})")) == {
        f"{m} {u}" for m in ("PUT", "POST") for u in ("/api/tags", "/api/tags/{param}")}


def test_websocket_on_the_same_host():
    found = calls("new WebSocket(`${location.protocol==='https:'?'wss:':'ws:'}//${location.host}/ws/live`)")
    assert {"WS wss://app.test/ws/live"} <= set(found) and all("app.test" in u for u in found)


@pytest.mark.parametrize("code", [
    "const m=new Map;m.get('user');m.get(k);cache.delete(id);",
    "headers.get('content-type');e.dataTransfer.get('text/plain');",
    "window.open('/help','_blank');window.open(u,'_self');",
    "fetch('a://x/y');fetch(`file://${p}`);",
    "const u='http://[';const v=`contenteditable=\"true\"`;fetch(u);",  # crashed 1.8.0
    "fetch(x);ax.get(y);",
])
def test_not_requests_to_the_site(code):
    assert calls(code) == {}


def test_recursion_and_cycles_end():
    code = ("const a=e=>b(e),b=e=>a(e);fetch(a('/x'));function r(e){return r(e+'/y')}fetch(r('/z'));"
            "class A extends A{go(){return this.go()}}fetch(new A().go());let q=q||q;fetch(q);")
    start = time.monotonic()
    calls(code)
    assert time.monotonic() - start < 5


def test_a_large_file_does_not_stall_the_scan():
    wrappers = "".join(f"const f{i}=(e,t)=>f{i + 1}(`/p{i}${{e}}`,t);" for i in range(60)) + "const f60=(e,t)=>fetch(e,t);"
    code = wrappers + "".join(f"f{i % 60}('/r{i}');" for i in range(3000)) + "x.get(y);" * 20000
    start = time.monotonic()
    calls(code)
    assert time.monotonic() - start < 40


def test_lazy_scripts_are_found_where_the_bundler_put_them():
    main = "https://app.test/base/assets/index.js"
    assert chunk_urls(main, 'import("./a-1.js");const d=["assets/b-2.js","assets/c.css"];x("/base/assets/d.js?v=1");') == [
        "https://app.test/base/assets/a-1.js", "https://app.test/base/assets/b-2.js", "https://app.test/base/assets/d.js"]
    # Next.js names its chunks in JSON inside the page
    page = r'self.__next_f.push([1,"[\"static/chunks/app/page-9f.js\"]"])'
    assert chunk_urls(SITE, page, ["https://app.test/_next/static/chunks/main.js"]) == [
        "https://app.test/_next/static/chunks/app/page-9f.js"]


@pytest.mark.parametrize("code,found", [
    ('{apiKey:"lNKDTZdJrE76Sg8WEyeN9mXT29l1xq7Q"}', 1),
    ("{secret:'a3c84b25409ea8ca1782ef17f94a42fc'}", 1),
    ("{secret:`Zwei-Faktor-Authentifizierung`,token:`--color--orange-500`,Token:'didCreateApiToken2'}", 0),
    ('{PASSWORD:"ERR_INVALID_SHARED_VIEW_PASSWORD",API_KEY:"your_api_key_here"}', 0),
    ("x='xoxb-the-token-0123456789'", 0),
])
def test_words_are_not_secrets(code, found):
    from falsealarm.modules.js_analysis import JSAnalysisModule

    assert len(JSAnalysisModule._secrets(code)) == found
