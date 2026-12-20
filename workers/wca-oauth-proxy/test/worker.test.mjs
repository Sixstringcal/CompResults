import test from "node:test";
import assert from "node:assert/strict";
import { handleRequest } from "../src/index.js";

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
