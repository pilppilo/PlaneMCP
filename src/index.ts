import { Container, getContainer } from "@cloudflare/containers";
import { forwardPlaneMcp } from "./plane-compat";
import { accessTokenSubject, handleOAuthRequest, isOAuthPath, wwwAuthenticate, GEMINI_MCP_PATH, type OAuthConfig, type OAuthStore } from "./oauth";

export { ContainerProxy } from "@cloudflare/containers";

const SELF_HOSTED_PLANE_ORIGIN = "https://plane.nuttydev.space";
const CONTAINER_PLANE_ORIGIN = "http://plane-api.invalid";

export interface Env {
  PLANE_MCP: DurableObjectNamespace<PlaneMcpContainer>;
  PUBLIC_BASE_URL: string;
  PLANE_BASE_URL: string;
  ALLOWED_REDIRECT_URIS: string;
  CONFIG_REV: string;
  OWNER_EMAILS: string;
  OWNER_APPROVAL_SECRET?: string;
  PLANE_API_KEY?: string;
  PLANE_WORKSPACE_SLUG?: string;
  SELF_HOSTED_PLANE_API_KEY?: string;
  SELF_HOSTED_PLANE_WORKSPACE_SLUG?: string;
  CF_ACCESS_CLIENT_ID?: string;
  CF_ACCESS_CLIENT_SECRET?: string;
  // Secrets (wrangler secret put)
  REDIS_URL?: string;
  PLANE_OAUTH_PROVIDER_CLIENT_ID?: string;
  PLANE_OAUTH_PROVIDER_CLIENT_SECRET?: string;
}

const VALID_SCOPES = new Set(["read", "write"]);

function usesSelfHostedPlane(env: Env) {
  return env.PLANE_BASE_URL === SELF_HOSTED_PLANE_ORIGIN;
}

function oauthConfigured(env: Env) {
  return !usesSelfHostedPlane(env) &&
    Boolean(env.PLANE_OAUTH_PROVIDER_CLIENT_ID && env.PLANE_OAUTH_PROVIDER_CLIENT_SECRET);
}

function fetchSelfHostedPlane(request: Request, env: Env): Promise<Response> | Response {
  const source = new URL(request.url);
  if (
    !usesSelfHostedPlane(env) ||
    source.origin !== CONTAINER_PLANE_ORIGIN ||
    !source.pathname.startsWith("/api/v1/")
  ) {
    return new Response("Forbidden", { status: 403 });
  }
  if (!env.CF_ACCESS_CLIENT_ID || !env.CF_ACCESS_CLIENT_SECRET) {
    return new Response("Plane Access service token is not configured", { status: 503 });
  }
  const target = new URL(SELF_HOSTED_PLANE_ORIGIN);
  target.pathname = source.pathname;
  target.search = source.search;
  const headers = new Headers(request.headers);
  headers.delete("host");
  headers.set("CF-Access-Client-Id", env.CF_ACCESS_CLIENT_ID);
  headers.set("CF-Access-Client-Secret", env.CF_ACCESS_CLIENT_SECRET);
  return fetch(target, { method: request.method, headers, body: request.body, redirect: "manual" })
    .then((response) => {
      if (response.status >= 300 && response.status < 400 && response.headers.has("location")) {
        return new Response("Unexpected redirect from Plane", { status: 502 });
      }
      return response;
    });
}

async function sha256(s: string) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// Fingerprint of the config the container starts with (secret values are hashed, never logged).
async function configFingerprint(env: Env) {
  return sha256(
    JSON.stringify([
      env.CONFIG_REV,
      env.PUBLIC_BASE_URL,
      env.PLANE_BASE_URL,
      env.ALLOWED_REDIRECT_URIS,
      env.REDIS_URL ?? "",
      env.PLANE_OAUTH_PROVIDER_CLIENT_ID ?? "",
      env.PLANE_OAUTH_PROVIDER_CLIENT_SECRET ?? "",
    ]),
  );
}

export class PlaneMcpContainer extends Container<Env> {
  defaultPort = 8211; // plane-mcp-server listens on 8211
  sleepAfter = "10m";
  enableInternet = true; // Plane Cloud and Upstash need outbound connections.

  static {
    this.outboundByHost = { [new URL(CONTAINER_PLANE_ORIGIN).hostname]: fetchSelfHostedPlane };
  }

  constructor(ctx: ConstructorParameters<typeof Container<Env>>[0], env: Env) {
    super(ctx, env);
    const configured = oauthConfigured(env);
    const vars: Record<string, string> = {
      PLANE_BASE_URL: env.PLANE_BASE_URL,
      PLANE_OAUTH_PROVIDER_BASE_URL: env.PUBLIC_BASE_URL,
      // The server refuses to boot without OAuth client credentials. Until the
      // real Plane OAuth app values are set, use throwaway values so the
      // API-key endpoint still works.
      PLANE_OAUTH_PROVIDER_CLIENT_ID: configured ? env.PLANE_OAUTH_PROVIDER_CLIENT_ID! : "not-configured",
      PLANE_OAUTH_PROVIDER_CLIENT_SECRET: configured
        ? env.PLANE_OAUTH_PROVIDER_CLIENT_SECRET!
        : crypto.randomUUID() + crypto.randomUUID(),
      PLANE_OAUTH_ALLOWED_REDIRECT_URIS: env.ALLOWED_REDIRECT_URIS,
      LOG_PAYLOADS: "false",
      LOG_USER_INFO: "false",
    };
    // Plane's header-auth provider and API client both use the internal URL.
    if (usesSelfHostedPlane(env)) vars.PLANE_INTERNAL_BASE_URL = CONTAINER_PLANE_ORIGIN;
    if (env.REDIS_URL) vars.REDIS_URL = env.REDIS_URL;
    this.envVars = vars;
  }

  /** Restart the container if it is running with an older config than this Worker version. */
  async ensureFresh(): Promise<string> {
    const want = await configFingerprint(this.env);
    const have = await this.ctx.storage.get<string>("cfgFingerprint");
    if (have === want) return "current";
    const state = await this.getState();
    const rawRunning = Boolean((this.ctx as any).container?.running);
    let action = "recorded";
    if (rawRunning || state.status === "running" || state.status === "healthy") {
      try {
        await this.stop();
      } catch (e) {
        console.error("stop failed", e instanceof Error ? e.message : String(e));
      }
      for (let i = 0; i < 100; i++) {
        if (!(this.ctx as any).container?.running) break;
        await new Promise((r) => setTimeout(r, 200));
      }
      if ((this.ctx as any).container?.running) {
        try {
          await (this.ctx as any).container.destroy();
        } catch {}
        for (let i = 0; i < 50 && (this.ctx as any).container?.running; i++) await new Promise((r) => setTimeout(r, 200));
      }
      await this.startAndWaitForPorts();
      action = `restarted (was ${state.status}, raw running ${rawRunning})`;
    }
    await this.ctx.storage.put("cfgFingerprint", want);
    console.log(`plane-mcp container config ${action} (rev ${this.env.CONFIG_REV})`);
    return action;
  }

  // ---- OAuth store for the Worker-as-authorization-server flow (/gemini/mcp) ----
  async kvGet(key: string): Promise<string | null> {
    const row = await this.ctx.storage.get<{ v: string; e?: number }>(`oauth:${key}`);
    if (!row) return null;
    if (row.e != null && row.e <= Date.now()) {
      await this.ctx.storage.delete(`oauth:${key}`);
      return null;
    }
    return row.v;
  }
  async kvPut(key: string, value: string, expiresAt?: number) {
    await this.ctx.storage.put(`oauth:${key}`, expiresAt == null ? { v: value } : { v: value, e: expiresAt });
  }
  async kvDelete(key: string) {
    await this.ctx.storage.delete(`oauth:${key}`);
  }
  async kvTake(key: string): Promise<string | null> {
    const row = await this.ctx.storage.get<{ v: string; e?: number }>(`oauth:${key}`);
    if (!row) return null;
    await this.ctx.storage.delete(`oauth:${key}`);
    if (row.e != null && row.e <= Date.now()) return null;
    return row.v;
  }

  // ---- popup bridge storage (see handleConsentBridge) ----
  async bridgeInit(txn: string, nonceHash: string) {
    await this.ctx.storage.put(`bridge:${txn}`, { nonceHash, exp: Date.now() + 15 * 60_000 });
  }
  async bridgeComplete(txn: string, location: string): Promise<boolean> {
    const b = await this.ctx.storage.get<any>(`bridge:${txn}`);
    if (!b || b.exp < Date.now()) return false;
    await this.ctx.storage.put(`bridge:${txn}`, { ...b, location });
    return true;
  }
  async bridgeGet(txn: string, nonceHash: string): Promise<{ state: string; location?: string }> {
    const b = await this.ctx.storage.get<any>(`bridge:${txn}`);
    if (!b || b.exp < Date.now() || b.nonceHash !== nonceHash) return { state: "unknown" };
    if (!b.location) return { state: "pending" };
    await this.ctx.storage.delete(`bridge:${txn}`);
    return { state: "done", location: b.location };
  }

  async debugState() {
    const want = await configFingerprint(this.env);
    const have = await this.ctx.storage.get<string>("cfgFingerprint");
    const st = await this.getState();
    return { fingerprintCurrent: want === have, status: st.status, rawRunning: Boolean((this.ctx as any).container?.running), rev: this.env.CONFIG_REV, allowlistInEnv: (this.envVars as any)?.PLANE_OAUTH_ALLOWED_REDIRECT_URIS };
  }

  override onError(error: unknown) {
    console.error("plane-mcp container error", error instanceof Error ? error.message : String(error));
    throw error;
  }
}

/**
 * Dynamic client registration shim: make DCR requests from clients like Gemini
 * acceptable to FastMCP (drop scopes it doesn't know, make sure the required
 * grant/response types are present), and log a summary (no secrets in DCR requests).
 */
async function handleRegister(request: Request, stub: DurableObjectStub<PlaneMcpContainer>): Promise<Response> {
  let body: any;
  try {
    body = await request.clone().json();
  } catch {
    return stub.fetch(request);
  }
  const original = {
    client_name: body?.client_name,
    redirect_uris: body?.redirect_uris,
    scope: body?.scope,
    grant_types: body?.grant_types,
    response_types: body?.response_types,
    token_endpoint_auth_method: body?.token_endpoint_auth_method,
  };
  if (body && typeof body === "object") {
    if (typeof body.scope === "string") {
      const kept = body.scope.split(/\s+/).filter((s: string) => VALID_SCOPES.has(s));
      if (kept.length) body.scope = kept.join(" ");
      else delete body.scope;
    }
    const gt = new Set<string>(Array.isArray(body.grant_types) ? body.grant_types : []);
    gt.add("authorization_code");
    gt.add("refresh_token");
    body.grant_types = [...gt];
    const rt = new Set<string>(Array.isArray(body.response_types) ? body.response_types : []);
    rt.add("code");
    body.response_types = [...rt];
  }
  const headers = new Headers(request.headers);
  headers.delete("content-length");
  headers.set("content-type", "application/json");
  const res = await stub.fetch(new Request(request.url, { method: "POST", headers, body: JSON.stringify(body) }));
  let outcome: any = { status: res.status };
  if (res.status >= 400) {
    try {
      outcome = { status: res.status, ...((await res.clone().json()) as object) };
    } catch {}
  }
  console.log(JSON.stringify({ event: "dcr_register", request: original, outcome }));
  return res;
}


function redactUrl(u: string) {
  try {
    const x = new URL(u);
    const params = [...x.searchParams.keys()];
    const err = x.searchParams.get("error");
    return { host: x.host, path: x.pathname, params, error: err ?? undefined, error_description: x.searchParams.get("error_description") ?? undefined };
  } catch {
    return { raw: "unparseable" };
  }
}

/**
 * api.plane.so/auth/o/authorize-app/ answers with `Cross-Origin-Opener-Policy: same-origin`
 * on its redirect. When Gemini opens the sign-in in a popup, that header severs the popup
 * from Gemini (window.opener is lost, popup looks closed), so Gemini gives up with
 * "Account linking is required" even though the popup finishes. Follow that one redirect
 * server-side (it only stores the request under a `resume` id; no cookies) and send the
 * browser straight to app.plane.so.
 */
async function skipPlaneCoopHop(res: Response, env: Env): Promise<Response> {
  if (res.status < 300 || res.status >= 400) return res;
  const loc = res.headers.get("location");
  if (!loc || !loc.startsWith(`${env.PLANE_BASE_URL}/auth/o/authorize-app/`)) return res;
  try {
    const up = await fetch(loc, { redirect: "manual" });
    const next = up.headers.get("location");
    if (up.status >= 300 && up.status < 400 && next) {
      const nextUrl = new URL(next, loc);
      if (nextUrl.hostname === "app.plane.so") {
        nextUrl.protocol = "https:";
        const headers = new Headers(res.headers);
        headers.set("location", nextUrl.toString());
        console.log(JSON.stringify({ event: "plane_authorize_hop_skipped", to: redactUrl(nextUrl.toString()) }));
        return new Response(null, { status: 302, headers });
      }
    }
    console.log(JSON.stringify({ event: "plane_authorize_hop_unexpected", status: up.status }));
  } catch (e) {
    console.error("plane authorize hop failed", e instanceof Error ? e.message : String(e));
  }
  return res;
}

const BRIDGE_COOKIE = "pm_bridge";

function getCookie(req: Request, name: string) {
  const c = req.headers.get("cookie") ?? "";
  for (const part of c.split(/;\s*/)) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i) === name) return decodeURIComponent(part.slice(i + 1));
  }
  return undefined;
}

function esc(s: string) {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

function isGoogleRedirect(loc: string) {
  try {
    const u = new URL(loc);
    return u.protocol === "https:" && /^oauth-redirect(-sandbox|-test)?\.googleusercontent\.com$/.test(u.hostname);
  } catch {
    return false;
  }
}

function page(title: string, body: string, extraHeaders: Record<string, string> = {}) {
  return new Response(
    `<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title>
<style>body{font-family:system-ui,sans-serif;max-width:520px;margin:12vh auto;padding:0 20px;color:#1f2937}button{font-size:16px;padding:12px 20px;border-radius:8px;border:0;background:#3f76ff;color:#fff;cursor:pointer}p{line-height:1.5}.muted{color:#6b7280;font-size:14px}</style></head><body>${body}</body></html>`,
    { status: 200, headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY", ...extraHeaders } },
  );
}

/**
 * Plane's sign-in (api.plane.so) sends `Cross-Origin-Opener-Policy: same-origin`, including on the
 * final approve redirect back to us. When Gemini's linking popup navigates through such a response,
 * the popup is cut off from Gemini, which then reports "Account linking is required" even though the
 * popup completes. So: keep Gemini's popup on our own domain, run the Plane sign-in in a separate
 * tab, and when that tab hits our callback, hand the result back to the popup, which then
 * redirects to Google itself.
 */
async function bridgeConsentResponse(res: Response, request: Request, txn: string, planeUrl: string, stub: DurableObjectStub<PlaneMcpContainer>) {
  const nonce = crypto.randomUUID() + crypto.randomUUID();
  await stub.bridgeInit(txn, await sha256(nonce));
  const headers: Record<string, string> = {};
  const setCookies: string[] = [];
  res.headers.forEach((v, k) => { if (k === "set-cookie") setCookies.push(v); });
  const statusUrl = `/__bridge/status?txn=${encodeURIComponent(txn)}`;
  const html = `<h2>Sign in to Plane</h2>
<p>Plane's sign-in opens in a new tab. Approve access there, then come back to this window. It continues on its own.</p>
<p><button id="go">Continue to Plane</button></p>
<p class="muted" id="st">Waiting for Plane…</p>
<script>
const planeUrl = ${JSON.stringify(planeUrl)};
document.getElementById("go").onclick = () => { window.open(planeUrl, "_blank", "noopener"); document.getElementById("st").textContent = "Finish signing in to Plane in the other tab…"; };
async function poll(){
  try {
    const r = await fetch(${JSON.stringify(statusUrl)}, {credentials:"same-origin", cache:"no-store"});
    const j = await r.json();
    if (j.state === "done" && j.location) { document.getElementById("st").textContent = "Connected. Returning to Gemini…"; window.location.replace(j.location); return; }
    if (j.state === "unknown") { document.getElementById("st").textContent = "This sign-in expired. Close this window and try again in Gemini."; return; }
  } catch (e) {}
  setTimeout(poll, 1500);
}
poll();
</script>`;
  const out = page("Sign in to Plane", html, headers);
  for (const c of setCookies) out.headers.append("set-cookie", c);
  out.headers.append("set-cookie", `${BRIDGE_COOKIE}=${encodeURIComponent(nonce)}; Path=/__bridge; Max-Age=900; Secure; HttpOnly; SameSite=Lax`);
  return out;
}

function oauthConfig(env: Env): OAuthConfig {
  const stub = getContainer(env.PLANE_MCP, "main");
  const store: OAuthStore = {
    get: (k) => stub.kvGet(k),
    put: (k, v, e) => stub.kvPut(k, v, e),
    delete: (k) => stub.kvDelete(k),
    take: (k) => stub.kvTake(k),
  };
  return {
    store,
    ownerEmails: [env.OWNER_EMAILS],
    ...(env.OWNER_APPROVAL_SECRET ? { approvalSecret: env.OWNER_APPROVAL_SECRET } : {}),
    publicOrigin: env.PUBLIC_BASE_URL,
    registrationQuota: 1000,
  };
}

async function handleGeminiMcp(request: Request, env: Env): Promise<Response> {
  const cors = { "access-control-allow-origin": "*", "access-control-expose-headers": "Mcp-Session-Id, WWW-Authenticate" };
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: { ...cors, "access-control-allow-methods": "GET, POST, DELETE, OPTIONS", "access-control-allow-headers": "Authorization, Content-Type, Mcp-Session-Id, Mcp-Protocol-Version, Last-Event-ID" } });
  }
  const m = /^Bearer\s+(\S+)\s*$/i.exec(request.headers.get("authorization") ?? "");
  const config = oauthConfig(env);
  const subject = m ? await accessTokenSubject(m[1], config, request) : null;
  if (!subject) {
    console.log(JSON.stringify({ event: "gemini_mcp_unauthorized", method: request.method, hadToken: Boolean(m) }));
    return Response.json({ error: "invalid_token" }, { status: 401, headers: { ...cors, "www-authenticate": wwwAuthenticate(env.PUBLIC_BASE_URL, m ? "invalid_token" : undefined) } });
  }
  const selfHosted = usesSelfHostedPlane(env);
  const apiKey = selfHosted ? env.SELF_HOSTED_PLANE_API_KEY : env.PLANE_API_KEY;
  const workspaceSlug = selfHosted ? env.SELF_HOSTED_PLANE_WORKSPACE_SLUG : env.PLANE_WORKSPACE_SLUG;
  if (!apiKey || !workspaceSlug) {
    console.log(JSON.stringify({ event: "gemini_mcp_no_plane_key", method: request.method }));
    return Response.json({ jsonrpc: "2.0", id: null, error: { code: -32000, message: "Plane API key is not configured on the server yet." } }, { status: 503, headers: cors });
  }
  const stub = getContainer(env.PLANE_MCP, "main");
  await stub.ensureFresh();
  const target = new URL(request.url);
  target.pathname = "/http/api-key/mcp";
  const headers = new Headers(request.headers);
  headers.set("authorization", `Bearer ${apiKey}`);
  headers.set("x-workspace-slug", workspaceSlug);
  const res = await forwardPlaneMcp(request, (body) => {
    const outboundHeaders = new Headers(headers);
    if (body) outboundHeaders.delete("content-length");
    return stub.fetch(new Request(target.toString(), {
      method: request.method,
      headers: outboundHeaders,
      body: body ? JSON.stringify(body) : request.body,
      redirect: "manual",
    }));
  });
  console.log(JSON.stringify({ event: "gemini_mcp", method: request.method, status: res.status }));
  const out = new Response(res.body, res);
  for (const [k, v] of Object.entries(cors)) out.headers.set(k, v);
  return out;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname === "/__worker_health") {
      return Response.json({ ok: true, oauthConfigured: oauthConfigured(env), redisConfigured: Boolean(env.REDIS_URL), configRev: env.CONFIG_REV });
    }
    if (url.pathname === "/__container_state") {
      return Response.json(await getContainer(env.PLANE_MCP, "main").debugState());
    }
    // Worker-as-authorization-server flow for Gemini (popup only ever sees this Worker's pages).
    if (isOAuthPath(url.pathname) || url.pathname === "/.well-known/oauth-authorization-server/gemini/mcp") {
      if (url.pathname === "/.well-known/oauth-authorization-server/gemini/mcp") {
        url.pathname = "/.well-known/oauth-authorization-server";
        request = new Request(url.toString(), request);
      }
      let regReq: any;
      if (url.pathname === "/oauth/register" && request.method === "POST") {
        try {
          const b: any = await request.clone().json();
          regReq = { client_name: b.client_name, redirect_uris: b.redirect_uris, grant_types: b.grant_types, response_types: b.response_types, token_endpoint_auth_method: b.token_endpoint_auth_method, scope: b.scope, keys: Object.keys(b) };
        } catch {}
      }
      const res = await handleOAuthRequest(request, oauthConfig(env));
      const p = url.pathname;
      if (regReq) console.log(JSON.stringify({ event: "as_register_request", request: regReq, status: res.status }));
      if (p.startsWith("/oauth/")) {
        let extra: any = {};
        if (p === "/oauth/token" && res.status === 200) {
          try { const j: any = await res.clone().json(); extra = { token_type: j.token_type, has_access: Boolean(j.access_token), has_refresh: Boolean(j.refresh_token), expires_in: j.expires_in }; } catch {}
        } else if (res.status >= 400) {
          try { const j: any = await res.clone().json(); extra = { error: j.error, error_description: j.error_description }; } catch {}
        }
        const loc = res.headers.get("location");
        console.log(JSON.stringify({ event: "as", path: p, method: request.method, status: res.status, ...extra, location: loc ? redactUrl(loc) : undefined }));
      }
      return res;
    }
    if (url.pathname === GEMINI_MCP_PATH) return handleGeminiMcp(request, env);
    if (url.pathname === "/.well-known/oauth-authorization-server" || url.pathname === "/.well-known/oauth-authorization-server/http/mcp") {
      url.pathname = "/.well-known/oauth-authorization-server/http";
      request = new Request(url.toString(), request);
    } else if (url.pathname === "/.well-known/oauth-protected-resource" || url.pathname === "/.well-known/oauth-protected-resource/http") {
      url.pathname = "/.well-known/oauth-protected-resource/http/mcp";
      request = new Request(url.toString(), request);
    }
    if (url.pathname === "/__bridge/status") {
      const txn = url.searchParams.get("txn") ?? "";
      const nonce = getCookie(request, BRIDGE_COOKIE);
      if (!txn || !nonce) return Response.json({ state: "unknown" }, { headers: { "cache-control": "no-store" } });
      const r = await getContainer(env.PLANE_MCP, "main").bridgeGet(txn, await sha256(nonce));
      return Response.json(r, { headers: { "cache-control": "no-store" } });
    }
    // In self-hosted mode only the owner-approved Gemini route may reach Plane.
    if (usesSelfHostedPlane(env)) return new Response("Not found", { status: 404 });

    // One shared instance: tokens live in Redis, so a single warm container is enough.
    const stub = getContainer(env.PLANE_MCP, "main");
    const fresh = await stub.ensureFresh();
    if (fresh !== "current") console.log(`container config: ${fresh} (rev ${env.CONFIG_REV})`);
    if (request.method === "POST" && (url.pathname === "/http/register" || url.pathname === "/register")) {
      return handleRegister(request, stub);
    }
    if (url.pathname.endsWith("/authorize")) {
      const ru = url.searchParams.get("redirect_uri");
      console.log(JSON.stringify({ event: "authorize", redirect_uri: ru, scope: url.searchParams.get("scope") }));
    }
    if (url.pathname === "/http/token" && request.method === "POST") {
      let info: any = {};
      try {
        const f = new URLSearchParams(await request.clone().text());
        info = {
          grant_type: f.get("grant_type"),
          has_client_id: f.has("client_id"),
          has_client_secret: f.has("client_secret"),
          basic_auth: (request.headers.get("authorization") ?? "").toLowerCase().startsWith("basic "),
          has_code_verifier: f.has("code_verifier"),
          redirect_uri: f.get("redirect_uri"),
          resource: f.get("resource"),
          content_type: request.headers.get("content-type"),
        };
      } catch {}
      const res = await stub.fetch(request);
      let err: any;
      if (res.status >= 400) {
        try { err = await res.clone().json(); } catch {}
      }
      console.log(JSON.stringify({ event: "token", request: info, status: res.status, error: err }));
      return res;
    }
    let consentTxn: string | null = null;
    if (url.pathname === "/http/consent" && request.method === "POST") {
      try {
        const f = new URLSearchParams(await request.clone().text());
        if (f.get("action") === "approve") consentTxn = f.get("txn_id");
      } catch {}
    }
    const res = await stub.fetch(request);
    if (url.pathname === "/http/auth/callback") {
      const loc = res.headers.get("location");
      console.log(JSON.stringify({ event: "callback", status: res.status, location: loc ? redactUrl(loc) : undefined }));
      const txn = url.searchParams.get("state");
      if (txn && loc && res.status >= 300 && res.status < 400 && isGoogleRedirect(loc)) {
        let completed = false;
        try { completed = await stub.bridgeComplete(txn, loc); } catch (e) { console.error("bridge complete failed", e instanceof Error ? e.message : String(e)); }
        if (completed) {
          console.log(JSON.stringify({ event: "bridge_completed" }));
          const out = page("Plane connected", `<h2>Plane is connected</h2><p>Go back to the Gemini window; it finishes on its own. You can close this tab.</p><script>setTimeout(()=>window.close(),1500)</script>`);
          res.headers.forEach((v, k) => { if (k === "set-cookie") out.headers.append("set-cookie", v); });
          return out;
        }
      }
      return res;
    }
    if ((url.pathname === "/http/consent" && request.method === "POST") || url.pathname === "/http/authorize") {
      const skipped = await skipPlaneCoopHop(res, env);
      const loc = skipped.headers.get("location") ?? "";
      if (consentTxn && skipped.status >= 300 && skipped.status < 400 && /^https:\/\/(app|api)\.plane\.so\//.test(loc)) {
        console.log(JSON.stringify({ event: "bridge_started" }));
        try {
          return await bridgeConsentResponse(skipped, request, consentTxn, loc, stub);
        } catch (e) {
          console.error("bridge start failed", e instanceof Error ? e.message : String(e));
        }
      }
      return skipped;
    }
    if (url.pathname === "/http/mcp") {
      const out = new Response(res.body, res);
      out.headers.set("access-control-expose-headers", "Mcp-Session-Id, WWW-Authenticate");
      return out;
    }
    return res;
  },
} satisfies ExportedHandler<Env>;
