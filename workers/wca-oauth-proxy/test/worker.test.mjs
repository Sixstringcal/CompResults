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
