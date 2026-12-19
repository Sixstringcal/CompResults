const DEFAULT_ALLOWED_ORIGINS = [
  "https://results.calvinnielson.com",
  "http://localhost:3000",
  "http://localhost:3001",
  "http://localhost:3002",
  "http://localhost:5173",
  "http://127.0.0.1:3000",
  "http://127.0.0.1:3001",
  "http://127.0.0.1:5173",
];

function parseList(raw, fallback) {
  if (!raw || typeof raw !== "string" || !raw.trim()) {
    return fallback;
  }
  return raw
    .split(",")
    .map((s) => s.trim().replace(/\/+$/, ""))
    .filter(Boolean);
}

function corsHeadersFor(origin, allowedOrigins) {
  const cleanOrigin = (origin || "").trim().replace(/\/+$/, "");
  const isAllowed = cleanOrigin.length > 0 && allowedOrigins.includes(cleanOrigin);
  const headers = {
    "Vary": "Origin",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "86400",
  };
  if (isAllowed) {
    headers["Access-Control-Allow-Origin"] = cleanOrigin;
  }
  return { headers, isAllowed };
}

function jsonResponse(body, status, extraHeaders = {}, cacheControl = "no-store") {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": cacheControl,
      ...extraHeaders,
    },
  });
}

function decodeHtmlEntities(str) {
  return String(str || "")
    .replace(/&quot;/g, "\"")
    .replace(/&#34;/g, "\"")
    .replace(/&#039;/g, "'")
    .replace(/&#39;/g, "'")
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&amp;/g, "&");
}

function extractHtmlAttr(tagHtml, attrName) {
  const re = new RegExp(`\\b${attrName}\\s*=\\s*(?:"([^"]*)"|'([^']*)')`, "i");
  const m = tagHtml.match(re);
  if (!m) return "";
  return decodeHtmlEntities(m[1] !== undefined ? m[1] : m[2] || "");
}

export function parseCubingChinaLiveHtml(html) {
  const raw = String(html || "");
  const containerMatch = raw.match(/<[^>]*\bid\s*=\s*(?:"live-container"|'live-container')[^>]*>/i);
  if (!containerMatch) {
    return null;
  }
  const tag = containerMatch[0];
  const compIdRaw = extractHtmlAttr(tag, "data-c");
  const competitionId = Number.parseInt(compIdRaw, 10);
  if (!Number.isFinite(competitionId) || competitionId <= 0) {
    return null;
  }
  let events = [];
  let params = null;
  const eventsRaw = extractHtmlAttr(tag, "data-events");
  if (eventsRaw) {
    try {
      events = JSON.parse(eventsRaw);
    } catch {
      events = [];
    }
  }
  const paramsRaw = extractHtmlAttr(tag, "data-params");
  if (paramsRaw) {
    try {
      params = JSON.parse(paramsRaw);
    } catch {
      params = null;
    }
  }
  return { competitionId, events, params };
}

async function queryCubingChinaWs(fetchImpl, competitionId, actionMsg, expectedType, timeoutMs = 8000) {
  const wsResp = await fetchImpl("https://cubing.com/ws", {
    headers: {
      Upgrade: "websocket",
      "User-Agent": "CompResults-Proxy/1.0",
    },
  });
  const ws = wsResp?.webSocket;
  if (!ws) {
    throw new Error(`CubingChina WebSocket upgrade failed (HTTP ${wsResp?.status || 0})`);
  }
  ws.accept();

  return await new Promise((resolve, reject) => {
    let done = false;
    let users = {};
    let payload = null;
    const finish = (err, val) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try {
        ws.close(1000, "done");
      } catch {}
      if (err) reject(err);
      else resolve(val);
    };

    const timer = setTimeout(() => {
      finish(new Error("Timed out waiting for CubingChina WebSocket response"));
    }, timeoutMs);

    ws.addEventListener("message", (ev) => {
      try {
        const msg = JSON.parse(String(ev?.data || ""));
        if (msg?.type === "users" && msg?.result && typeof msg.result === "object") {
          users = msg.result;
        }
        if (msg?.type === expectedType) {
          payload = msg?.result ?? [];
          finish(null, { users, payload });
        }
      } catch {}
    });

    ws.addEventListener("error", () => {
      finish(new Error("CubingChina WebSocket error"));
    });

    ws.addEventListener("close", () => {
      if (!done) {
        if (payload !== null) {
          finish(null, { users, payload });
        } else {
          finish(new Error("CubingChina WebSocket closed before response"));
        }
      }
    });

    try {
      ws.send(JSON.stringify({ type: "competition", competitionId }));
      ws.send(JSON.stringify(actionMsg));
    } catch (err) {
      finish(err);
    }
  });
}

function isAllowedRedirectUri(redirectUri, allowedOrigins, allowedRedirectUris) {
  if (!redirectUri || typeof redirectUri !== "string") {
    return false;
  }
  const trimmed = redirectUri.trim();
  if (allowedRedirectUris.length > 0) {
    return allowedRedirectUris.includes(trimmed);
  }
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      return false;
    }
    return allowedOrigins.includes(parsed.origin);
  } catch {
    return false;
  }
}

function resolveWcaConfig(env, targetEnv) {
  const isStaging = targetEnv === "staging";
  if (isStaging) {
    return {
      tokenUrl: "https://staging.worldcubeassociation.org/oauth/token",
      clientId: (env.WCA_STAGING_CLIENT_ID || "").trim(),
      clientSecret: (env.WCA_STAGING_CLIENT_SECRET || "").trim(),
    };
  }
  return {
    tokenUrl: "https://www.worldcubeassociation.org/oauth/token",
    clientId: (env.WCA_CLIENT_ID || "").trim(),
    clientSecret: (env.WCA_CLIENT_SECRET || "").trim(),
  };
}

function sanitizeTokenResponse(raw) {
  const out = {};
  if (typeof raw?.access_token === "string") out.access_token = raw.access_token;
  if (typeof raw?.refresh_token === "string") out.refresh_token = raw.refresh_token;
  if (typeof raw?.token_type === "string") out.token_type = raw.token_type;
  if (typeof raw?.expires_in === "number") out.expires_in = raw.expires_in;
  if (typeof raw?.scope === "string") out.scope = raw.scope;
  if (typeof raw?.created_at === "number") out.created_at = raw.created_at;
  return out;
}

async function fetchCubingChinaApiJson(fetchImpl, apiPath, accessKey = "") {
  let targetUrl = `https://api.cubing.com${apiPath}`;
  const cleanKey = typeof accessKey === "string" ? accessKey.trim() : "";
  if (cleanKey && /^[A-Za-z0-9_-]{4,64}$/.test(cleanKey)) {
    targetUrl += `?k=${encodeURIComponent(cleanKey)}`;
  }
  const res = await fetchImpl(targetUrl, {
    method: "GET",
    headers: {
      Accept: "application/json",
      "User-Agent": "CompResults-Proxy/1.0",
    },
  });
  if (!res.ok) {
    return { ok: false, status: res.status, data: null };
  }
  let parsed = null;
  try {
    parsed = await res.json();
  } catch {
    parsed = null;
  }
  return { ok: true, status: res.status, data: parsed };
}

export async function handleRequest(request, env = {}, fetchImpl = fetch) {
  const url = new URL(request.url);
  const allowedOrigins = parseList(env.ALLOWED_ORIGINS, DEFAULT_ALLOWED_ORIGINS);
  const allowedRedirectUris = parseList(env.ALLOWED_REDIRECT_URIS, []);
  const origin = request.headers.get("Origin") || "";
  const { headers: corsHeaders, isAllowed } = corsHeadersFor(origin, allowedOrigins);

  if (request.method === "OPTIONS") {
    if (origin && !isAllowed) {
      return new Response(null, { status: 403, headers: corsHeaders });
    }
    return new Response(null, { status: 204, headers: corsHeaders });
  }

  if (request.method === "GET" && url.pathname === "/robots.txt") {
    return new Response("User-agent: *\nDisallow: /\n", {
      status: 200,
      headers: {
        "Content-Type": "text/plain; charset=utf-8",
        "Cache-Control": "public, max-age=86400",
      },
    });
  }

  if (request.method === "GET" && (url.pathname === "/" || url.pathname === "/health")) {
    return jsonResponse(
      {
        ok: true,
        service: "compresults-wca-oauth",
        configured: Boolean((env.WCA_CLIENT_ID || "").trim() && (env.WCA_CLIENT_SECRET || "").trim()),
        cubingChinaProxy: true,
      },
      200,
      corsHeaders
    );
  }

  // CubingChina live competition API v2 + legacy WebSocket proxy (GET)
  if (request.method === "GET" && url.pathname.startsWith("/cubingchina/")) {
    if (!isAllowed) {
      return jsonResponse(
        { error: "forbidden_origin", error_description: "Origin is missing or not in ALLOWED_ORIGINS." },
        403,
        corsHeaders
      );
    }

    const accessKey = url.searchParams.get("k") || "";

    if (url.pathname === "/cubingchina/v2/recent-records") {
      try {
        const up = await fetchCubingChinaApiJson(fetchImpl, "/live-records/recent");
        if (!up.ok) {
          return jsonResponse(
            { error: "cubingchina_upstream_error", error_description: `CubingChina API returned HTTP ${up.status}` },
            up.status === 404 ? 404 : 502,
            corsHeaders
          );
        }
        const records = Array.isArray(up.data?.data) ? up.data.data : Array.isArray(up.data) ? up.data : [];
        return jsonResponse({ ok: true, records }, 200, corsHeaders, "public, max-age=30");
      } catch (err) {
        return jsonResponse(
          { error: "cubingchina_network_error", error_description: String(err?.message || err) },
          502,
          corsHeaders
        );
      }
    }

    const v2RoundsMatch = url.pathname.match(/^\/cubingchina\/v2\/comp\/([A-Za-z0-9_-]{2,80})\/rounds$/);
    if (v2RoundsMatch) {
      const alias = v2RoundsMatch[1];
      try {
        const up = await fetchCubingChinaApiJson(
          fetchImpl,
          `/competitions/${encodeURIComponent(alias)}/live/rounds`,
          accessKey
        );
        if (!up.ok) {
          return jsonResponse(
            { error: "cubingchina_upstream_error", error_description: `CubingChina API returned HTTP ${up.status}` },
            up.status === 404 ? 404 : 502,
            corsHeaders
          );
        }
        const rounds = Array.isArray(up.data) ? up.data : Array.isArray(up.data?.data) ? up.data.data : [];
        return jsonResponse({ ok: true, alias, rounds }, 200, corsHeaders, "public, max-age=15");
      } catch (err) {
        return jsonResponse(
          { error: "cubingchina_network_error", error_description: String(err?.message || err) },
          502,
          corsHeaders
        );
      }
    }

    const v2ResultsMatch = url.pathname.match(
      /^\/cubingchina\/v2\/comp\/([A-Za-z0-9_-]{2,80})\/results\/([a-z0-9]{2,12})\/(\d{1,2})$/
    );
    if (v2ResultsMatch) {
      const alias = v2ResultsMatch[1];
      const eventId = v2ResultsMatch[2];
      const roundNumber = Number.parseInt(v2ResultsMatch[3], 10);
      try {
        const up = await fetchCubingChinaApiJson(
          fetchImpl,
          `/competitions/${encodeURIComponent(alias)}/live/results/${encodeURIComponent(eventId)}/${roundNumber}`,
          accessKey
        );
        if (!up.ok) {
          return jsonResponse(
            { error: "cubingchina_upstream_error", error_description: `CubingChina API returned HTTP ${up.status}` },
            up.status === 404 ? 404 : 502,
            corsHeaders
          );
        }
        const round = up.data?.round ?? null;
        const results = Array.isArray(up.data?.results) ? up.data.results : [];
        return jsonResponse(
          { ok: true, alias, eventId, roundNumber, round, results },
          200,
          corsHeaders,
          "public, max-age=8"
        );
      } catch (err) {
        return jsonResponse(
          { error: "cubingchina_network_error", error_description: String(err?.message || err) },
          502,
          corsHeaders
        );
      }
    }

    const v2PodiumsMatch = url.pathname.match(/^\/cubingchina\/v2\/comp\/([A-Za-z0-9_-]{2,80})\/podiums$/);
    if (v2PodiumsMatch) {
      const alias = v2PodiumsMatch[1];
      try {
        const up = await fetchCubingChinaApiJson(
          fetchImpl,
          `/competitions/${encodeURIComponent(alias)}/live/podiums`,
          accessKey
        );
        if (!up.ok) {
          return jsonResponse(
            { error: "cubingchina_upstream_error", error_description: `CubingChina API returned HTTP ${up.status}` },
            up.status === 404 ? 404 : 502,
            corsHeaders
          );
        }
        const podiums = Array.isArray(up.data?.data) ? up.data.data : Array.isArray(up.data) ? up.data : [];
        return jsonResponse({ ok: true, alias, podiums }, 200, corsHeaders, "public, max-age=20");
      } catch (err) {
        return jsonResponse(
          { error: "cubingchina_network_error", error_description: String(err?.message || err) },
          502,
          corsHeaders
        );
      }
    }

    const v2RecordsMatch = url.pathname.match(/^\/cubingchina\/v2\/comp\/([A-Za-z0-9_-]{2,80})\/records$/);
    if (v2RecordsMatch) {
      const alias = v2RecordsMatch[1];
      try {
        const up = await fetchCubingChinaApiJson(
          fetchImpl,
          `/competitions/${encodeURIComponent(alias)}/live/records`,
          accessKey
        );
        if (!up.ok) {
          return jsonResponse(
            { error: "cubingchina_upstream_error", error_description: `CubingChina API returned HTTP ${up.status}` },
            up.status === 404 ? 404 : 502,
            corsHeaders
          );
        }
        const records = Array.isArray(up.data?.data) ? up.data.data : Array.isArray(up.data) ? up.data : [];
        return jsonResponse({ ok: true, alias, records }, 200, corsHeaders, "public, max-age=15");
      } catch (err) {
        return jsonResponse(
          { error: "cubingchina_network_error", error_description: String(err?.message || err) },
          502,
          corsHeaders
        );
      }
    }

    const compMatch = url.pathname.match(/^\/cubingchina\/comp\/([A-Za-z0-9_-]{2,80})$/);
    if (compMatch) {
      const alias = compMatch[1];
      try {
        const htmlRes = await fetchImpl(`https://cubing.com/live/${encodeURIComponent(alias)}`, {
          method: "GET",
          headers: {
            Accept: "text/html,application/xhtml+xml",
            "User-Agent": "CompResults-Proxy/1.0",
          },
        });
        if (!htmlRes.ok) {
          return jsonResponse(
            { error: "cubingchina_upstream_error", error_description: `CubingChina returned HTTP ${htmlRes.status}` },
            htmlRes.status === 404 ? 404 : 502,
            corsHeaders
          );
        }
        const html = await htmlRes.text();
        const parsed = parseCubingChinaLiveHtml(html);
        if (!parsed) {
          return jsonResponse(
            { error: "cubingchina_not_live", error_description: "Live container metadata not found on CubingChina page." },
            404,
            corsHeaders
          );
        }
        return jsonResponse(
          {
            ok: true,
            alias,
            competitionId: parsed.competitionId,
            events: parsed.events,
            params: parsed.params,
          },
          200,
          corsHeaders,
          "public, max-age=30"
        );
      } catch (err) {
        return jsonResponse(
          { error: "cubingchina_network_error", error_description: String(err?.message || err) },
          502,
          corsHeaders
        );
      }
    }

    const recMatch = url.pathname.match(/^\/cubingchina\/records\/(\d{1,8})$/);
    if (recMatch) {
      const compId = Number.parseInt(recMatch[1], 10);
      try {
        const { users, payload } = await queryCubingChinaWs(
          fetchImpl,
          compId,
          { type: "result", action: "record" },
          "record.all"
        );
        return jsonResponse(
          {
            ok: true,
            competitionId: compId,
            users,
            records: Array.isArray(payload) ? payload : [],
          },
          200,
          corsHeaders,
          "public, max-age=15"
        );
      } catch (err) {
        return jsonResponse(
          { error: "cubingchina_ws_error", error_description: String(err?.message || err) },
          502,
          corsHeaders
        );
      }
    }

    const roundMatch = url.pathname.match(/^\/cubingchina\/round\/(\d{1,8})\/([a-z0-9]{2,12})\/([a-z0-9]{1,8})$/);
    if (roundMatch) {
      const compId = Number.parseInt(roundMatch[1], 10);
      const eventId = roundMatch[2];
      const roundCode = roundMatch[3];
      try {
        const { users, payload } = await queryCubingChinaWs(
          fetchImpl,
          compId,
          {
            type: "result",
            action: "fetch",
            params: { event: eventId, round: roundCode, filter: "all" },
          },
          "result.all"
        );
        return jsonResponse(
          {
            ok: true,
            competitionId: compId,
            event: eventId,
            round: roundCode,
            users,
            results: Array.isArray(payload) ? payload : [],
          },
          200,
          corsHeaders,
          "public, max-age=10"
        );
      } catch (err) {
        return jsonResponse(
          { error: "cubingchina_ws_error", error_description: String(err?.message || err) },
          502,
          corsHeaders
        );
      }
    }

    return jsonResponse({ error: "not_found" }, 404, corsHeaders);
  }

  if (request.method !== "POST") {
    return jsonResponse({ error: "method_not_allowed" }, 405, corsHeaders);
  }

  // Require an allowlisted browser Origin on all POST token endpoints (blocks headerless bots/scanners)
  if (!isAllowed) {
    return jsonResponse(
      { error: "forbidden_origin", error_description: "Origin is missing or not in ALLOWED_ORIGINS." },
      403,
      corsHeaders
    );
  }

  const contentLength = Number(request.headers.get("Content-Length") || "0");
  if (Number.isFinite(contentLength) && contentLength > 4096) {
    return jsonResponse({ error: "payload_too_large" }, 413, corsHeaders);
  }

  let rawBody;
  let payload;
  try {
    rawBody = await request.text();
    if (rawBody.length > 4096) {
      return jsonResponse({ error: "payload_too_large" }, 413, corsHeaders);
    }
    payload = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ error: "invalid_json", error_description: "Expected JSON body." }, 400, corsHeaders);
  }

  const targetEnv = payload?.env === "staging" ? "staging" : "production";
  const wca = resolveWcaConfig(env, targetEnv);
  if (!wca.clientId || !wca.clientSecret) {
    return jsonResponse(
      {
        error: "server_misconfigured",
        error_description: `Missing WCA OAuth credentials for ${targetEnv} on Worker.`,
      },
      500,
      corsHeaders
    );
  }

  const form = new URLSearchParams();
  form.set("client_id", wca.clientId);
  form.set("client_secret", wca.clientSecret);

  if (url.pathname === "/oauth/exchange") {
    const code = typeof payload?.code === "string" ? payload.code.trim() : "";
    const redirectUri = typeof payload?.redirect_uri === "string" ? payload.redirect_uri.trim() : "";
    if (!code || code.length < 8 || code.length > 512) {
      return jsonResponse({ error: "invalid_request", error_description: "Invalid or missing authorization code." }, 400, corsHeaders);
    }
    if (!isAllowedRedirectUri(redirectUri, allowedOrigins, allowedRedirectUris)) {
      return jsonResponse(
        { error: "invalid_redirect_uri", error_description: "redirect_uri is not allowlisted." },
        400,
        corsHeaders
      );
    }
    form.set("grant_type", "authorization_code");
    form.set("code", code);
    form.set("redirect_uri", redirectUri);
  } else if (url.pathname === "/oauth/refresh") {
    const refreshToken = typeof payload?.refresh_token === "string" ? payload.refresh_token.trim() : "";
    if (!refreshToken || refreshToken.length < 8 || refreshToken.length > 512) {
      return jsonResponse({ error: "invalid_request", error_description: "Invalid or missing refresh_token." }, 400, corsHeaders);
    }
    form.set("grant_type", "refresh_token");
    form.set("refresh_token", refreshToken);
  } else {
    return jsonResponse({ error: "not_found" }, 404, corsHeaders);
  }

  let wcaRes;
  try {
    wcaRes = await fetchImpl(wca.tokenUrl, {
      method: "POST",
      headers: {
        "Content-Type": "application/x-www-form-urlencoded",
        "Accept": "application/json",
      },
      body: form.toString(),
    });
  } catch (err) {
    return jsonResponse(
      { error: "upstream_network_error", error_description: String(err?.message || err) },
      502,
      corsHeaders
    );
  }

  let wcaBody = {};
  try {
    wcaBody = await wcaRes.json();
  } catch {
    wcaBody = {};
  }

  if (!wcaRes.ok) {
    return jsonResponse(
      {
        error: typeof wcaBody?.error === "string" ? wcaBody.error : "token_exchange_failed",
        error_description:
          typeof wcaBody?.error_description === "string"
            ? wcaBody.error_description
            : `WCA OAuth returned HTTP ${wcaRes.status}`,
      },
      wcaRes.status,
      corsHeaders
    );
  }

  return jsonResponse(sanitizeTokenResponse(wcaBody), 200, corsHeaders);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env, fetch);
  },
};
