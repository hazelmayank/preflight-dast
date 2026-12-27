"""The front-end parser reads the common call shapes, and leaves out what it cannot read for certain."""

import pytest

from preflight.recon.api_map import ApiMap
from preflight.recon.js_parser import add_js_to_map


def parsed(js: str) -> ApiMap:
    amap = ApiMap()
    add_js_to_map(amap, js)
    return amap


def found(js: str) -> set[str]:
    return set(parsed(js).endpoints)


API = 'const API = "/api/v1";\n'


# -- fetch ------------------------------------------------------------------------------------------------
def test_a_fetch_without_options_is_a_get():
    assert found(API + 'fetch("/health"); fetch(`${API}/me`); window.fetch(API + "/wallet");') == {
        "GET /health", "GET /api/v1/me", "GET /api/v1/wallet"}


def test_a_fetch_reads_its_method_past_nested_options_and_keeps_the_body_names():
    amap = parsed(API + 'fetch(`${API}/bookings/${id}/pay`, {headers: {a: "1", ...auth}, method: "POST",\n'
                        '  body: JSON.stringify({amount, currency: "INR"})});')
    ep = amap.endpoints["POST /api/v1/bookings/{booking_id}/pay"]
    assert set(ep.body_fields) == {"amount", "currency"}


def test_a_fetch_with_options_but_no_method_is_a_get():
    assert found('fetch("/api/v1/me", {headers: {accept: "x"}, credentials: "include"});') == {
        "GET /api/v1/me"}


@pytest.mark.parametrize("js", [
    'fetch("/x", opts);',  # the options may hold a method
    'fetch("/x", {...opts, headers: {}});',
    'fetch("/x", {method: m});',
    'fetch("/x", {method});',
    "fetch(url);",
    'fetch(base + "/x");',
    'fetch("https://cdn.example/x");',
    'fetch("//cdn.example/x");',
    'fetch("locales/en");',
    'fetch("/static/vendor.js");',  # a file of the front end, not an API
    'fetch(ok ? "/a" : "/b");',
    'fetch("/bookings/{id}".replace("{id}", id));',
    'http.fetch("/x");',  # someone's own wrapper: it may add a prefix
    'fetch("/x"',  # never closed
])
def test_a_fetch_that_cannot_be_read_for_certain_is_left_out(js):
    assert found(js) == set()


def test_the_body_of_a_helper_is_not_an_endpoint():
    """``const get = (p) => fetch(API + p)``: "/api/v1" itself is not a route."""
    assert found(API + "const get = (p) => fetch(API + p);\n"
                       'const read = (p) => fetch("/api/v1" + p);\n'
                       "const two = (p) => fetch(`${API}${p}`);\n") == set()


# -- axios ------------------------------------------------------------------------------------------------
def test_axios_calls_and_their_bodies():
    amap = parsed('axios.get("/api/v1/me");\n'
                  'axios.post(`/api/v1/bookings/${id}/refunds`, {amount, reason: "x"}, {timeout: 5});\n'
                  'axios.get("/api/v1/search", {params: {city, nights}});\n'
                  'axios({method: "delete", url: "/api/v1/users/" + id});\n'
                  'axios.request({url: "/api/v1/wallet"});\n')
    assert set(amap.endpoints) == {
        "GET /api/v1/me", "POST /api/v1/bookings/{booking_id}/refunds", "GET /api/v1/search",
        "DELETE /api/v1/users/{user_id}", "GET /api/v1/wallet"}
    assert set(amap.endpoints["POST /api/v1/bookings/{booking_id}/refunds"].body_fields) == {
        "amount", "reason"}
    assert set(amap.endpoints["GET /api/v1/search"].query_params) == {"city", "nights"}


def test_an_axios_instance_adds_its_own_base_path():
    js = (API + 'const http = axios.create({baseURL: API, timeout: 9});\n'
                'const old = axios.create({baseURL: "/api/v0/"});\n'
                'http.get("/me"); http.put("users/" + id, {role}); old.get(`/bookings/${id}`);\n'
                'axios.get("/health");')
    assert found(js) == {"GET /api/v1/me", "PUT /api/v1/users/{user_id}", "GET /api/v0/bookings/{booking_id}",
                         "GET /health"}


def test_an_axios_default_base_path_is_used():
    assert found('axios.defaults.baseURL = "/api/v1";\naxios.get("/me");') == {"GET /api/v1/me"}


@pytest.mark.parametrize("base", ['"https://pay.example/api"', "process.env.API_URL", "window.BASE"])
def test_an_axios_instance_for_an_unknown_base_is_left_out(base):
    assert found(f"const pay = axios.create({{baseURL: {base}}});\npay.get('/charges');") == set()


def test_get_on_something_that_is_not_axios_is_not_a_call():
    assert found('cache.get("/me"); params.get("/x"); router.get("/admin", show);') == set()


# -- constants --------------------------------------------------------------------------------------------
def test_route_constants_are_followed():
    js = (API + 'const BOOKINGS = API + "/bookings", USERS = `${API}/users`;\n'
                'const ROUTES = {wallet: "/wallet", booking: (id) => `/bookings/${id}`};\n'
                'fetch(BOOKINGS); axios.get(USERS); fetch(`${BOOKINGS}/${id}/ticket`, {method: "POST"});\n'
                'call("GET", ROUTES.wallet); call("POST", ROUTES.booking(id) + "/cancel");\n')
    assert found(js) == {"GET /api/v1/bookings", "GET /api/v1/users",
                         "POST /api/v1/bookings/{booking_id}/ticket", "GET /api/v1/wallet",
                         "POST /api/v1/bookings/{booking_id}/cancel"}


def test_a_constant_with_two_values_or_that_is_also_a_parameter_is_not_used():
    assert found('const url = "/a";\nfetch(url);\n{ const url = "/b"; }') == set()
    assert found('const url = "/a";\nconst get = (url) => fetch(url);') == set()
    assert found('function get(id, url = "/a") { return fetch(url); }\nconst url = "/a";') == set()


def test_a_constant_named_in_a_condition_is_still_a_constant():
    assert found(API + 'if (API) { fetch(API + "/me"); }') == {"GET /api/v1/me"}


# -- paths ------------------------------------------------------------------------------------------------
def test_a_joined_query_string_is_not_part_of_the_path():
    amap = parsed(API + 'fetch(API + "/bookings" + qs); fetch(`${API}/users${queryString}`);\n'
                        'fetch(API + "/search?city=" + city); fetch(`${API}/pnr/${code}?full=${f}`);')
    assert set(amap.endpoints) == {"GET /api/v1/bookings", "GET /api/v1/users", "GET /api/v1/search",
                                   "GET /api/v1/pnr/{pnr_id}"}
    assert set(amap.endpoints["GET /api/v1/search"].query_params) == {"city"}
    assert set(amap.endpoints["GET /api/v1/pnr/{pnr_id}"].query_params) == {"full"}


def test_a_helper_path_joined_with_plus_is_read():
    assert found(API + 'call("POST", "/bookings/" + encodeURIComponent(id) + "/pay", {amount});') == {
        "POST /api/v1/bookings/{booking_id}/pay"}


def test_an_xhr_path_gets_no_prefix():
    assert found(API + 'xhr.open("GET", "/internal/status");') == {"GET /internal/status"}


def test_a_large_minified_bundle_is_read_in_reasonable_time():
    import time

    js = 'function a(b,c){return b==="x"?{d:1,e:[2,3]}:fetch(c)}var q={k:"/z",m:3},r="/foo";' * 20_000
    started = time.perf_counter()
    assert found(js + 'fetch("/api/v1/me")') == {"GET /api/v1/me"}
    assert time.perf_counter() - started < 20
