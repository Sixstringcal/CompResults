import fs from "node:fs";
import path from "node:path";

const distIndexPath = path.join(process.cwd(), "dist", "index.html");
if (!fs.existsSync(distIndexPath)) {
  process.exit(0);
}

const clientId = (process.env.VITE_WCA_OAUTH_CLIENT_ID || "").trim();
const redirectUri = (process.env.VITE_WCA_OAUTH_REDIRECT_URI || "").trim();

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
