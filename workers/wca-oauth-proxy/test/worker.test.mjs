import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../src/index.js";
import {
  generateVapidKeyPair,
  buildVapidAuthHeader,
  encryptWebPushPayload,
  base64UrlEncode,
  base64UrlDecode,
} from "../src/webpush.js";
import {
  recordMatchesRule,
  buildRecordPushPayload,
  runAlertsCron,
} from "../src/alerts.js";

const TEST_ENV = {
  WCA_CLIENT_ID: "test-client-id",
  WCA_CLIENT_SECRET: "super-secret-value-never-leak",
  ALLOWED_ORIGINS: "https://results.calvinnielson.com,http://localhost:3000",
};

test("GET /health returns configured status", async () => {
  const req = new Request("https://oauth.example.workers.dev/health", {
    method: "GET",
    headers: { Origin: "https://results.calvinnielson.com" },
  });
  const res = await handleRequest(req, TEST_ENV);
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Access-Control-Allow-Origin"), "https://results.calvinnielson.com");
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.configured, true);
});

test("GET /robots.txt disallows crawlers and POST without Origin is rejected with 403", async () => {
  const robotsReq = new Request("https://oauth.example.workers.dev/robots.txt", { method: "GET" });
  const robotsRes = await handleRequest(robotsReq, TEST_ENV);
  assert.equal(robotsRes.status, 200);
  const robotsTxt = await robotsRes.text();
  assert.equal(robotsTxt.includes("Disallow: /"), true);

  const noOriginReq = new Request("https://oauth.example.workers.dev/oauth/refresh", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ refresh_token: "wca-refresh-12345" }),
  });
  const noOriginRes = await handleRequest(noOriginReq, TEST_ENV);
  assert.equal(noOriginRes.status, 403);
});

test("OPTIONS and POST reject disallowed origins with 403", async () => {
  const preflight = new Request("https://oauth.example.workers.dev/oauth/refresh", {
    method: "OPTIONS",
    headers: { Origin: "https://evil.example" },
  });
  const preRes = await handleRequest(preflight, TEST_ENV);
  assert.equal(preRes.status, 403);
  assert.equal(preRes.headers.get("Access-Control-Allow-Origin"), null);

  const postReq = new Request("https://oauth.example.workers.dev/oauth/refresh", {
    method: "POST",
    headers: {
      Origin: "https://evil.example",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ refresh_token: "rt-123" }),
  });
  const postRes = await handleRequest(postReq, TEST_ENV);
  assert.equal(postRes.status, 403);
});

test("POST /oauth/exchange validates redirect_uri and exchanges code via WCA without leaking secret", async () => {
  // Reject non-allowlisted redirect_uri
  const badReq = new Request("https://oauth.example.workers.dev/oauth/exchange", {
    method: "POST",
    headers: {
      Origin: "https://results.calvinnielson.com",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ code: "abc", redirect_uri: "https://phishing.example/" }),
  });
  const badRes = await handleRequest(badReq, TEST_ENV);
  assert.equal(badRes.status, 400);

  // Valid exchange
  let capturedUrl = "";
  let capturedBody = "";
  const mockFetch = async (url, init) => {
    capturedUrl = String(url);
    capturedBody = String(init.body);
    return new Response(
      JSON.stringify({
        access_token: "wca-access-1",
        refresh_token: "wca-refresh-1",
        token_type: "Bearer",
        expires_in: 7200,
        scope: "public manage_competitions",
        created_at: 1797000000,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  const goodReq = new Request("https://oauth.example.workers.dev/oauth/exchange", {
    method: "POST",
    headers: {
      Origin: "https://results.calvinnielson.com",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      code: "auth-code-xyz",
      redirect_uri: "https://results.calvinnielson.com/",
      env: "production",
    }),
  });
  const goodRes = await handleRequest(goodReq, TEST_ENV, mockFetch);
  assert.equal(goodRes.status, 200);
  assert.equal(capturedUrl, "https://www.worldcubeassociation.org/oauth/token");
  const params = new URLSearchParams(capturedBody);
  assert.equal(params.get("grant_type"), "authorization_code");
  assert.equal(params.get("code"), "auth-code-xyz");
  assert.equal(params.get("client_id"), "test-client-id");
  assert.equal(params.get("client_secret"), "super-secret-value-never-leak");
  assert.equal(params.get("redirect_uri"), "https://results.calvinnielson.com/");

  const rawText = await goodRes.text();
  assert.equal(rawText.includes("super-secret-value-never-leak"), false);
  const body = JSON.parse(rawText);
  assert.equal(body.access_token, "wca-access-1");
  assert.equal(body.refresh_token, "wca-refresh-1");
  assert.equal(body.expires_in, 7200);
});

test("POST /oauth/refresh rotates refresh token and propagates invalid_grant errors", async () => {
  let capturedParams = null;
  const mockFetchOk = async (url, init) => {
    capturedParams = new URLSearchParams(String(init.body));
    return new Response(
      JSON.stringify({
        access_token: "wca-access-2",
        refresh_token: "wca-refresh-2",
        token_type: "Bearer",
        expires_in: 7200,
      }),
      { status: 200, headers: { "Content-Type": "application/json" } }
    );
  };

  const req = new Request("https://oauth.example.workers.dev/oauth/refresh", {
    method: "POST",
    headers: {
      Origin: "https://results.calvinnielson.com",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ refresh_token: "wca-refresh-1" }),
  });
  const res = await handleRequest(req, TEST_ENV, mockFetchOk);
  assert.equal(res.status, 200);
  assert.equal(capturedParams.get("grant_type"), "refresh_token");
  assert.equal(capturedParams.get("refresh_token"), "wca-refresh-1");
  const body = await res.json();
  assert.equal(body.access_token, "wca-access-2");
  assert.equal(body.refresh_token, "wca-refresh-2");

  // Propagate 400 invalid_grant
  const mockFetchFail = async () =>
    new Response(
      JSON.stringify({ error: "invalid_grant", error_description: "Refresh token revoked" }),
      { status: 400, headers: { "Content-Type": "application/json" } }
    );
  const failReq = new Request("https://oauth.example.workers.dev/oauth/refresh", {
    method: "POST",
    headers: {
      Origin: "https://results.calvinnielson.com",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ refresh_token: "revoked-refresh-token" }),
  });
  const failRes = await handleRequest(failReq, TEST_ENV, mockFetchFail);
  assert.equal(failRes.status, 400);
  const failBody = await failRes.json();
  assert.equal(failBody.error, "invalid_grant");
});

function createMockWsFetch(replyType, replyPayload) {
  const sent = [];
  const mockFetch = async (url, init) => {
    assert.equal(String(url), "https://cubing.com/ws");
    assert.equal(init?.headers?.Upgrade, "websocket");
    const listeners = { message: [], error: [], close: [] };
    const ws = {
      accept() {},
      addEventListener(type, fn) {
        if (listeners[type]) listeners[type].push(fn);
      },
      send(raw) {
        const msg = JSON.parse(raw);
        sent.push(msg);
        if (msg.type === "competition") {
          queueMicrotask(() => {
            for (const fn of listeners.message) {
              fn({
                data: JSON.stringify({
                  type: "users",
                  result: { "7": { name: "Xuanyi Geng", wcaid: "2023GENG02" } },
                }),
              });
            }
          });
        } else if (msg.type === "result") {
          queueMicrotask(() => {
            for (const fn of listeners.message) {
              fn({
                data: JSON.stringify({
                  type: replyType,
                  result: replyPayload,
                }),
              });
            }
          });
        }
      },
      close() {},
    };
    return { status: 101, webSocket: ws };
  };
  return { mockFetch, sent };
}

test("GET /cubingchina/comp/:alias parses #live-container metadata and enforces Origin", async () => {
  const blocked = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/comp/BeijingOpen2026", {
      method: "GET",
      headers: { Origin: "https://evil.example" },
    }),
    TEST_ENV
  );
  assert.equal(blocked.status, 403);

  const sampleHtml = `<html><body><div id="live-container" data-c="1482" data-events="[{&quot;i&quot;:&quot;333&quot;,&quot;rs&quot;:[{&quot;i&quot;:&quot;1&quot;,&quot;f&quot;:&quot;a&quot;}]}]" data-params="{&quot;e&quot;:&quot;333&quot;,&quot;r&quot;:&quot;1&quot;}"></div></body></html>`;
  const mockFetch = async (url) => {
    assert.equal(String(url), "https://cubing.com/live/BeijingOpen2026");
    return new Response(sampleHtml, { status: 200, headers: { "Content-Type": "text/html" } });
  };
  const res = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/comp/BeijingOpen2026", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV,
    mockFetch
  );
  assert.equal(res.status, 200);
  assert.equal(res.headers.get("Cache-Control"), "public, max-age=30");
  const body = await res.json();
  assert.equal(body.ok, true);
  assert.equal(body.competitionId, 1482);
  assert.equal(body.events[0].i, "333");
  assert.equal(body.params.e, "333");
});

test("GET /cubingchina/records/:id and /round/:id/:event/:round proxy CubingChina WebSocket messages", async () => {
  const recMock = createMockWsFetch("record.all", [
    { n: 7, e: "fto", r: "1", f: "a", b: 1200, a: 1380, sr: "WR", ar: "WR" },
  ]);
  const recRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/records/1482", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV,
    recMock.mockFetch
  );
  assert.equal(recRes.status, 200);
  assert.equal(recMock.sent[0].competitionId, 1482);
  assert.equal(recMock.sent[1].action, "record");
  const recBody = await recRes.json();
  assert.equal(recBody.records.length, 1);
  assert.equal(recBody.records[0].ar, "WR");
  assert.equal(recBody.users["7"].wcaid, "2023GENG02");

  const rdMock = createMockWsFetch("result.all", [
    { n: 7, f: "a", b: 380, a: 410, v: [380, 410, 405, 415, 500], sr: "", ar: "WR" },
  ]);
  const rdRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/round/1482/333/f", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV,
    rdMock.mockFetch
  );
  assert.equal(rdRes.status, 200);
  assert.equal(rdMock.sent[1].action, "fetch");
  assert.equal(rdMock.sent[1].params.event, "333");
  assert.equal(rdMock.sent[1].params.round, "f");
  const rdBody = await rdRes.json();
  assert.equal(rdBody.results.length, 1);
  assert.equal(rdBody.results[0].a, 410);

  const badRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/records/notanumber", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV
  );
  assert.equal(badRes.status, 404);
});

test("GET /cubingchina/v2/* proxies api.cubing.com REST endpoints with optional access key and Origin check", async () => {
  const blocked = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/v2/comp/Hangzhou-Winter-2026/rounds", {
      method: "GET",
      headers: { Origin: "https://evil.example" },
    }),
    TEST_ENV
  );
  assert.equal(blocked.status, 403);

  const calls = [];
  const mockFetch = async (url) => {
    const u = String(url);
    calls.push(u);
    if (u.includes("/live/rounds")) {
      return new Response(
        JSON.stringify([{ id: 9730, competitionId: 1622, eventId: "333", roundNumber: 3, status: "live", round: { format: "a" } }]),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (u.includes("/live/results/333/3")) {
      return new Response(
        JSON.stringify({
          round: { id: 9730, eventId: "333", roundNumber: 3, status: "live", round: { format: "a" } },
          results: [{ id: 1, best: 357, average: 407, position: 1, attempts: [424, 415, 357, 410, 395] }],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (u.includes("/live/podiums")) {
      return new Response(
        JSON.stringify({ data: [{ eventId: "333", roundNumber: 3, results: [{ position: 1, best: 357, average: 407 }] }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (u.includes("/live/records")) {
      return new Response(
        JSON.stringify({ data: [{ id: 421146, eventId: "777", roundNumber: 1, regionalAverageRecord: "AsR" }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (u.includes("/live-records/recent")) {
      return new Response(
        JSON.stringify({ data: [{ resultId: 421146, eventId: "777", type: "average", record: "AsR", value: 9785 }] }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response("Not found", { status: 404 });
  };

  const roundsRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/v2/comp/Hangzhou-Winter-2026/rounds?k=R2HcUS8GbTE", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV,
    mockFetch
  );
  assert.equal(roundsRes.status, 200);
  assert.equal(calls[0], "https://api.cubing.com/competitions/Hangzhou-Winter-2026/live/rounds?k=R2HcUS8GbTE");
  const roundsBody = await roundsRes.json();
  assert.equal(roundsBody.rounds.length, 1);
  assert.equal(roundsBody.rounds[0].eventId, "333");

  const resultsRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/v2/comp/Hangzhou-Winter-2026/results/333/3?k=R2HcUS8GbTE", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV,
    mockFetch
  );
  assert.equal(resultsRes.status, 200);
  const resultsBody = await resultsRes.json();
  assert.equal(resultsBody.results.length, 1);
  assert.equal(resultsBody.results[0].average, 407);

  const podRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/v2/comp/Hangzhou-Winter-2026/podiums", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV,
    mockFetch
  );
  assert.equal(podRes.status, 200);
  assert.equal((await podRes.json()).podiums.length, 1);

  const recRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/v2/comp/Lishui-Open-2026/records", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV,
    mockFetch
  );
  assert.equal(recRes.status, 200);
  assert.equal((await recRes.json()).records[0].regionalAverageRecord, "AsR");

  const recentRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/cubingchina/v2/recent-records", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV,
    mockFetch
  );
  assert.equal(recentRes.status, 200);
  assert.equal((await recentRes.json()).records[0].record, "AsR");
});

test("GET /home/bootstrap and /home/records-snapshot aggregate & slim upstream payloads with Origin enforcement", async () => {
  const blocked = await handleRequest(
    new Request("https://oauth.example.workers.dev/home/bootstrap", {
      method: "GET",
      headers: { Origin: "https://evil.example" },
    }),
    TEST_ENV
  );
  assert.equal(blocked.status, 403);

  const mockFetch = async (url) => {
    const u = String(url);
    if (u.includes("/api/v1/competitions/live")) {
      return new Response(
        JSON.stringify({
          in_progress_competitions: [
            {
              id: "FMC2026",
              name: "FMC 2026",
              short_display_name: "FMC 2026",
              start_date: "2026-12-19",
              end_date: "2026-12-20",
              city: "Multiple Cities",
              country_iso2: "XW",
              event_ids: ["333fm"],
              main_event_id: "333fm",
              huge_unused_blob: "x".repeat(5000),
            },
          ],
          past_competitions: [],
          upcoming_competitions: [],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (u.includes("live.worldcubeassociation.org/api")) {
      return new Response(
        JSON.stringify({ data: { competitions: [{ id: "1", name: "Live Open 2026" }], recentRecords: [] } }),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (u.includes("/api/v0/competitions")) {
      return new Response(
        JSON.stringify([
          {
            id: "HangzhouWinter2026",
            name: "Hangzhou Winter 2026",
            start_date: "2026-12-19",
            end_date: "2026-12-19",
            city: "Hangzhou",
            event_ids: ["333"],
            website: "https://cubing.com/competition/Hangzhou-Winter-2026",
            huge_unused_blob: "y".repeat(2000),
          },
        ]),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    if (u.includes("/api/v0/records")) {
      return new Response(JSON.stringify({ world_records: { "333": { single: 305 } } }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }
    if (u.includes("/api/v0/countries")) {
      return new Response(
        JSON.stringify([{ id: "USA", iso2: "US", continentId: "_North America", name: "United States", extra: "drop" }]),
        { status: 200, headers: { "Content-Type": "application/json" } }
      );
    }
    return new Response("Not found", { status: 404 });
  };

  const bootRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/home/bootstrap", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV,
    mockFetch
  );
  assert.equal(bootRes.status, 200);
  const bootText = await bootRes.text();
  assert.ok(!bootText.includes("huge_unused_blob"), "must strip unused WCA fields");
  const boot = JSON.parse(bootText);
  assert.equal(boot.ok, true);
  assert.equal(boot.ilr.in_progress[0].id, "FMC2026");
  assert.equal(boot.wcaLive.data.competitions[0].name, "Live Open 2026");
  assert.equal(boot.cnComps[0].id, "HangzhouWinter2026");

  const snapRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/home/records-snapshot", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    TEST_ENV,
    mockFetch
  );
  assert.equal(snapRes.status, 200);
  const snap = await snapRes.json();
  assert.equal(snap.records.world_records["333"].single, 305);
  assert.equal(snap.countries[0].iso2, "US");
  assert.equal(snap.countries[0].extra, undefined);
});

function createMockKv() {
  const store = new Map();
  const kv = {
    store,
    listCalls: 0,
    async get(key, type) {
      if (!store.has(key)) return null;
      const val = store.get(key);
      return type === "json" ? JSON.parse(val) : val;
    },
    async put(key, value) {
      store.set(key, String(value));
    },
    async delete(key) {
      store.delete(key);
    },
    async list({ prefix = "" } = {}) {
      kv.listCalls++;
      const keys = [];
      for (const k of store.keys()) {
        if (k.startsWith(prefix)) keys.push({ name: k });
      }
      return { keys, list_complete: true };
    },
  };
  return kv;
}

test("Web Push RFC 8291 encryption and VAPID ES256 JWT verify cleanly", async () => {
  const vapid = await generateVapidKeyPair();
  assert.equal(base64UrlDecode(vapid.publicKey).length, 65);
  const authHeader = await buildVapidAuthHeader(
    "https://fcm.googleapis.com/fcm/send/test-token",
    vapid.publicKey,
    vapid.privateKey,
    "mailto:alerts@calvinnielson.com"
  );
  assert.ok(authHeader.startsWith("vapid t="));
  const jwt = authHeader.split("t=")[1].split(",")[0];
  const [h, p, s] = jwt.split(".");
  assert.equal(JSON.parse(new TextDecoder().decode(base64UrlDecode(h))).alg, "ES256");
  const claims = JSON.parse(new TextDecoder().decode(base64UrlDecode(p)));
  assert.equal(claims.aud, "https://fcm.googleapis.com");

  // Verify ES256 signature with VAPID public key
  const pubKey = await crypto.subtle.importKey(
    "raw",
    base64UrlDecode(vapid.publicKey),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"]
  );
  const sigValid = await crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    pubKey,
    base64UrlDecode(s),
    new TextEncoder().encode(`${h}.${p}`)
  );
  assert.equal(sigValid, true, "VAPID JWT signature must verify");

  // Encrypt Web Push payload for a generated browser ECDH keypair
  const clientKp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const clientPub = base64UrlEncode(new Uint8Array(await crypto.subtle.exportKey("raw", clientKp.publicKey)));
  const authSecret = base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
  const encrypted = await encryptWebPushPayload(JSON.stringify({ title: "WR!" }), clientPub, authSecret);
  // Header: 16B salt + 4B rs(4096) + 1B idlen(65) + 65B as_public = 86 bytes + ciphertext + 16B GCM tag
  assert.ok(encrypted.length > 86 + 16);
  assert.equal(encrypted[20], 65, "aes128gcm header idlen must be 65");
  assert.equal(encrypted[21], 4, "as_public must start with uncompressed 0x04");
});

test("Record alert rule matching enforces WCA WR/CR/NR hierarchy, regions, events, and consistent PNG icon", () => {
  const usWrFmc = {
    key: "ilr:FMC2026:333fm:average:2033:Calvin",
    tag: "WR",
    eventId: "333fm",
    resultType: "average",
    value: 2033,
    personName: "Calvin Nielson",
    countryIso2: "US",
    continentId: "_North America",
    competitionId: "FMC2026",
    competitionName: "FMC Mistletoe 2026",
    roundId: "333fm-r1",
  };
  const plCrFto = {
    key: "wl:Warsaw2027:fto:single:1104:Tymon",
    tag: "CR",
    eventId: "fto",
    resultType: "single",
    value: 1104,
    personName: "Tymon",
    countryIso2: "PL",
    continentId: "_Europe",
    competitionId: "Warsaw2027",
    competitionName: "Warsaw Open 2027",
    roundId: "fto-r1",
  };
  const jpNr333 = {
    key: "wl:Tokyo2026:333:single:398:Ruihang",
    tag: "NR",
    eventId: "333",
    resultType: "single",
    value: 398,
    personName: "Test Cuber",
    countryIso2: "JP",
    continentId: "_Asia",
    competitionId: "Tokyo2026",
    competitionName: "Tokyo Open 2026",
    roundId: "333-r1",
  };

  assert.equal(recordMatchesRule({ tier: "WR", region: "WORLD", events: [], resultType: "both" }, usWrFmc), true);
  assert.equal(recordMatchesRule({ tier: "WR", region: "WORLD", events: [], resultType: "both" }, plCrFto), false);
  // WCA hierarchy: US NR rule MUST match a US WR!
  assert.equal(recordMatchesRule({ tier: "NR", region: "US", events: ["333fm"], resultType: "average" }, usWrFmc), true);
  assert.equal(recordMatchesRule({ tier: "NR", region: "US", events: ["333fm"], resultType: "single" }, usWrFmc), false);
  // NA CR rule matches US WR, rejects Europe CR
  assert.equal(recordMatchesRule({ tier: "CR", region: "_North America", events: [], resultType: "both" }, usWrFmc), true);
  assert.equal(recordMatchesRule({ tier: "CR", region: "_North America", events: [], resultType: "both" }, plCrFto), false);
  assert.equal(recordMatchesRule({ tier: "CR", region: "_Europe", events: ["fto"], resultType: "single" }, plCrFto), true);
  assert.equal(recordMatchesRule({ tier: "NR", region: "JP", events: ["333"], resultType: "both" }, jpNr333), true);

  const payload = buildRecordPushPayload(usWrFmc);
  assert.equal(payload.icon, "./icons/icon-192.png");
  assert.equal(payload.badge, "./icons/badge-96.png");
  assert.ok(payload.title.includes("WR"));
  assert.ok(payload.title.includes("FMC Mean"));
  assert.ok(payload.body.includes("20.33"));
  assert.equal(payload.url, "./#/comp/FMC2026/round/333fm-r1");
});

test("Push subscribe/test/unsubscribe endpoints and Cron seeding + delivery + 410 cleanup", async () => {
  const vapid = await generateVapidKeyPair();
  const kv = createMockKv();
  const pushEnv = {
    ...TEST_ENV,
    ALERTS_KV: kv,
    VAPID_PUBLIC_KEY: vapid.publicKey,
    VAPID_PRIVATE_KEY: vapid.privateKey,
  };

  const clientKp = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const p256dh = base64UrlEncode(new Uint8Array(await crypto.subtle.exportKey("raw", clientKp.publicKey)));
  const auth = base64UrlEncode(crypto.getRandomValues(new Uint8Array(16)));
  const sub = {
    endpoint: "https://fcm.googleapis.com/fcm/send/sub-active-1",
    keys: { p256dh, auth },
  };
  const expiredSub = {
    endpoint: "https://fcm.googleapis.com/fcm/send/sub-expired-2",
    keys: { p256dh, auth },
  };

  // GET /push/vapid-public-key
  const keyRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/push/vapid-public-key", {
      method: "GET",
      headers: { Origin: "https://results.calvinnielson.com" },
    }),
    pushEnv
  );
  assert.equal(keyRes.status, 200);
  const keyBody = await keyRes.json();
  assert.equal(keyBody.configured, true);
  assert.equal(keyBody.publicKey, vapid.publicKey);

  // Subscribe both active and soon-to-be-expired subs
  const subRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/push/subscribe", {
      method: "POST",
      headers: { Origin: "https://results.calvinnielson.com", "Content-Type": "application/json" },
      body: JSON.stringify({
        subscription: sub,
        rules: [{ id: "r1", tier: "WR", region: "WORLD", events: [], resultType: "both" }],
        paused: false,
      }),
    }),
    pushEnv
  );
  assert.equal(subRes.status, 200);
  const subBody = await subRes.json();
  assert.equal(subBody.ok, true);
  assert.equal(subBody.ruleCount, 1);

  await handleRequest(
    new Request("https://oauth.example.workers.dev/push/subscribe", {
      method: "POST",
      headers: { Origin: "https://results.calvinnielson.com", "Content-Type": "application/json" },
      body: JSON.stringify({
        subscription: expiredSub,
        rules: [{ id: "r1", tier: "WR", region: "WORLD", events: [], resultType: "both" }],
        paused: false,
      }),
    }),
    pushEnv
  );

  // Cron Run 1 (first seed): records exist, must NOT spam subscribers
  let pushedEndpoints = [];
  let recordStage = 1;
  const cronFetch = async (url, init) => {
    const u = String(url);
    if (u.includes("/api/v0/countries")) {
      return new Response(JSON.stringify([{ iso2: "CN", continentId: "_Asia" }, { iso2: "US", continentId: "_North America" }]), { status: 200 });
    }
    if (u.includes("live.worldcubeassociation.org/api")) {
      const recs = [
        {
          id: "rec-old",
          type: "average",
          tag: "WR",
          attemptResult: 395,
          result: {
            enteredAt: new Date().toISOString(),
            person: { name: "Old WR", wcaId: "2019OLD01", country: { iso2: "CN" } },
            round: { number: 1, competitionEvent: { event: { id: "333" }, competition: { wcaId: "OldComp2026", name: "Old Comp 2026" } } },
          },
        },
      ];
      if (recordStage >= 2) {
        recs.push({
          id: "rec-new",
          type: "single",
          tag: "WR",
          attemptResult: 301,
          result: {
            enteredAt: new Date().toISOString(),
            person: { name: "New WR Cuber", wcaId: "2020NEW01", country: { iso2: "US" } },
            round: { number: 2, competitionEvent: { event: { id: "333" }, competition: { wcaId: "NewComp2026", name: "New Comp 2026" } } },
          },
        });
      }
      return new Response(JSON.stringify({ data: { recentRecords: recs } }), { status: 200 });
    }
    if (u.includes("api.cubing.com/live-records/recent")) {
      return new Response(JSON.stringify({ data: [] }), { status: 200 });
    }
    if (u.includes("/api/v1/competitions/live")) {
      return new Response(JSON.stringify({ in_progress: [] }), { status: 200 });
    }
    if (u.includes("fcm.googleapis.com")) {
      pushedEndpoints.push({ url: u, encoding: init?.headers?.["Content-Encoding"], auth: init?.headers?.["Authorization"] });
      if (u.includes("sub-expired-2")) {
        return new Response("Gone", { status: 410 });
      }
      return new Response("", { status: 201 });
    }
    return new Response("Not found", { status: 404 });
  };

  // Reset listCalls counter after initial index creation and verify Cron does ZERO kv.list() calls
  const listCallsBeforeCron = kv.listCalls;
  const run1 = await runAlertsCron(pushEnv, cronFetch);
  assert.equal(run1.seeded, true);
  assert.equal(run1.sent, 0, "first seed must never spam historical records");
  assert.equal(pushedEndpoints.length, 0);
  assert.equal(kv.listCalls, listCallsBeforeCron, "Cron must never call kv.list() once subs_index_v1 exists");

  // Cron Run 2: brand new WR appears -> sends encrypted push to active sub, cleans up 410 expired sub
  recordStage = 2;
  const run2 = await runAlertsCron(pushEnv, cronFetch);
  assert.equal(run2.newRecords, 1);
  assert.equal(run2.sent, 1);
  assert.equal(run2.expiredRemoved, 1);
  assert.equal(pushedEndpoints.length, 2);
  assert.equal(pushedEndpoints[0].encoding, "aes128gcm");
  assert.ok(pushedEndpoints[0].auth.startsWith("vapid t="));
  assert.equal(kv.listCalls, listCallsBeforeCron, "Cron Run 2 must also do 0 kv.list() calls");

  // Expired subscription was removed from subs_index_v1; active remains
  const idxAfterCleanup = await kv.get("subs_index_v1", "json");
  assert.equal(Object.keys(idxAfterCleanup.subs).length, 1);

  // Test /push/test endpoint
  pushedEndpoints = [];
  const testRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/push/test", {
      method: "POST",
      headers: { Origin: "https://results.calvinnielson.com", "Content-Type": "application/json" },
      body: JSON.stringify({ subscription: sub }),
    }),
    pushEnv,
    cronFetch
  );
  assert.equal(testRes.status, 200);
  assert.equal(pushedEndpoints.length, 1);

  // Unsubscribe removes remaining sub from subs_index_v1
  const unsubRes = await handleRequest(
    new Request("https://oauth.example.workers.dev/push/unsubscribe", {
      method: "POST",
      headers: { Origin: "https://results.calvinnielson.com", "Content-Type": "application/json" },
      body: JSON.stringify({ endpoint: sub.endpoint }),
    }),
    pushEnv
  );
  assert.equal(unsubRes.status, 200);
  const idxAfterUnsub = await kv.get("subs_index_v1", "json");
  assert.equal(Object.keys(idxAfterUnsub.subs).length, 0);
});
