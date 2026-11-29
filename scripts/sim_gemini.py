"""Simulate Gemini's custom-app OAuth + MCP flow against /gemini/mcp. Prints no secrets."""
import os, sys, json, urllib.request, urllib.parse, hashlib, base64, secrets, re
U = "https://plane-mcp.cokernel.workers.dev"
APPROVAL = os.environ["OWNER_APPROVAL_SECRET"]
I = "e21482449616355cb30892db"
URIS = [f"https://{h}.googleusercontent.com/{p}/user_bound_custom-mcp-{I}" for p in ("r", "a") for h in ("oauth-redirect-sandbox", "oauth-redirect-test", "oauth-redirect")]
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k): return None
op = urllib.request.build_opener(NoRedir)
def req(url, data=None, headers={}, method=None):
    r = urllib.request.Request(url, data=data, headers={"user-agent": "sim-gemini", **headers}, method=method)
    try: resp = op.open(r, timeout=90)
    except urllib.error.HTTPError as e: resp = e
    return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
results = []
def step(name, ok, info=""):
    results.append((name, ok)); print(f"[{'PASS' if ok else 'FAIL'}] {name} {info}")
form = {"content-type": "application/x-www-form-urlencoded"}
s, h, b = req(U + "/oauth/register", json.dumps({"client_name": "Google", "redirect_uris": URIS, "grant_types": ["authorization_code", "refresh_token"], "response_types": ["code"], "token_endpoint_auth_method": "client_secret_post"}).encode(), {"content-type": "application/json", "user-agent": "OpenAuth"})
d = json.loads(b); cid, cs = d.get("client_id"), d.get("client_secret")
step("register", s == 201 and bool(cs), f"status={s} redirects={len(d.get('redirect_uris', []))}")
ver = secrets.token_urlsafe(48); ch = base64.urlsafe_b64encode(hashlib.sha256(ver.encode()).digest()).rstrip(b"=").decode()
ru = URIS[2]; state = "st-" + secrets.token_urlsafe(64)
q = urllib.parse.urlencode({"response_type": "code", "client_id": cid, "redirect_uri": ru, "scope": "plane", "resource": U + "/gemini/mcp", "code_challenge": ch, "code_challenge_method": "S256", "state": state})
s, h, b = req(U + "/oauth/authorize?" + q)
m = re.search(r'name="txn" value="([^"]+)"', b)
step("authorize (approval page)", s == 200 and bool(m), f"status={s}")
s, h, b = req(U + "/oauth/authorize", urllib.parse.urlencode({"txn": m.group(1), "secret": APPROVAL}).encode(), form)
loc = h.get("location", ""); lq = urllib.parse.parse_qs(urllib.parse.urlparse(loc).query)
step("approve -> Google redirect", s == 302 and loc.startswith(ru) and lq.get("state", [""])[0] == state and "code" in lq, f"status={s}")
code = lq["code"][0]
s, h, b = req(U + "/oauth/token", urllib.parse.urlencode({"grant_type": "authorization_code", "code": code, "redirect_uri": ru, "client_id": cid, "client_secret": cs, "code_verifier": ver, "resource": U + "/gemini/mcp"}).encode(), form)
t = json.loads(b)
step("token", s == 200 and t.get("token_type") == "Bearer" and t.get("refresh_token") and t.get("expires_in"), f"status={s} token_type={t.get('token_type')} expires_in={t.get('expires_in')} refresh={bool(t.get('refresh_token'))}")
auth = {"authorization": "Bearer " + t["access_token"], "content-type": "application/json", "accept": "application/json, text/event-stream"}
sid = None
def mcp(method, params, id_=None):
    global sid
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    if id_ is not None: body["id"] = id_
    hh = dict(auth, **({"mcp-session-id": sid} if sid else {}), **{"mcp-protocol-version": "2025-06-18"})
    s, h, b = req(U + "/gemini/mcp", json.dumps(body).encode(), hh)
    if h.get("mcp-session-id"): sid = h["mcp-session-id"]
    msg = None
    if "text/event-stream" in h.get("content-type", ""):
        for line in b.splitlines():
            if line.startswith("data:"):
                try: msg = json.loads(line[5:].strip())
                except Exception: pass
    elif b.strip():
        try: msg = json.loads(b)
        except Exception: msg = {"raw": b[:200]}
    return s, msg
s, msg = mcp("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "Gemini-sim", "version": "1"}}, 1)
step("mcp initialize", s == 200 and msg and "result" in msg, f"status={s} server={(msg or {}).get('result', {}).get('serverInfo')} err={(msg or {}).get('error')}")
mcp("notifications/initialized", {})
s, msg = mcp("tools/list", {}, 2)
tools = (msg or {}).get("result", {}).get("tools", [])
step("tools/list", s == 200 and len(tools) > 0, f"status={s} tools={len(tools)}")
names = [x["name"] for x in tools]
print("tool names:", ", ".join(names))
s, msg = mcp("tools/call", {"name": "project", "arguments": {"action": "list"}}, 3)
res = (msg or {}).get("result", {})
txt = "".join(c.get("text", "") for c in res.get("content", []) if c.get("type") == "text")
count = None
try:
    data = res.get("structuredContent") or json.loads(txt)
    if isinstance(data, dict):
        for k in ("results", "projects", "items", "result"):
            if isinstance(data.get(k), list): count = len(data[k]); break
        if count is None and isinstance(data.get("count"), int): count = data["count"]
    elif isinstance(data, list): count = len(data)
except Exception: pass
step("tools/call project list", s == 200 and not res.get("isError") and bool(txt or res.get("structuredContent")), f"status={s} isError={res.get('isError')} projects={count} err={(msg or {}).get('error')}")
if count is None: print("result shape:", txt[:300].replace("\n", " "))
s, h, b = req(U + "/oauth/revoke", urllib.parse.urlencode({"token": t["refresh_token"], "token_type_hint": "refresh_token", "client_id": cid, "client_secret": cs}).encode(), form)
s2, msg2 = mcp("tools/list", {}, 4)
step("revoke test tokens", s in (200, 204) and s2 == 401, f"revoke={s} mcp_after={s2}")
print("test client_id:", cid)
print("SUMMARY:", "ALL PASS" if all(ok for _, ok in results) else "SOME FAILED")
