import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const distIndexPath = path.join(root, "dist", "index.html");
if (!fs.existsSync(distIndexPath)) {
  process.exit(0);
}

function loadEnvFile(filename) {
  const fullPath = path.join(root, filename);
  const out = {};
  if (!fs.existsSync(fullPath)) {
    return out;
  }
  const lines = fs.readFileSync(fullPath, "utf8").split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) {
      continue;
    }
    const eqIdx = line.indexOf("=");
    if (eqIdx <= 0) {
      continue;
    }
    const key = line.slice(0, eqIdx).trim();
    let val = line.slice(eqIdx + 1).trim();
    if (
      (val.startsWith("\"") && val.endsWith("\"")) ||
      (val.startsWith("'") && val.endsWith("'"))
    ) {
      val = val.slice(1, -1);
    }
    out[key] = val;
  }
  return out;
}

// Precedence: process.env > .env.local > .env (never reads any client secret)
const fileEnv = { ...loadEnvFile(".env"), ...loadEnvFile(".env.local") };
const clientId = (process.env.VITE_WCA_OAUTH_CLIENT_ID || fileEnv.VITE_WCA_OAUTH_CLIENT_ID || "").trim();
const redirectUri = (process.env.VITE_WCA_OAUTH_REDIRECT_URI || fileEnv.VITE_WCA_OAUTH_REDIRECT_URI || "").trim();

if (!clientId && !redirectUri) {
  process.exit(0);
}

const cfg = {};
if (clientId) {
  cfg.oauthClientId = clientId;
}
if (redirectUri) {
  cfg.oauthRedirectUri = redirectUri;
}

const safeJson = JSON.stringify(cfg).replace(/</g, "\\u003c");
const scriptTag = `<script>window.__COMPRESULTS_CONFIG__=${safeJson};</script>`;
const html = fs.readFileSync(distIndexPath, "utf8");
const updated = html.includes("</head>")
  ? html.replace("</head>", `${scriptTag}</head>`)
  : `${scriptTag}${html}`;

fs.writeFileSync(distIndexPath, updated, "utf8");
