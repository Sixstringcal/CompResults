const DEFAULT_ALLOWED_ORIGINS = [
  "https://results.calvinnielson.com",
  "http://localhost:3000",
  "http://localhost:3002",
  "http://localhost:5173",
  "http://127.0.0.1:3000",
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

function jsonResponse(body, status, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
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
      },
      200,
      corsHeaders
    );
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
