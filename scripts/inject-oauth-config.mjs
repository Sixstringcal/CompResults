import fs from "node:fs";
import path from "node:path";

const root = process.cwd();
const distDir = path.join(root, "dist");
const distIndexPath = path.join(distDir, "index.html");
if (!fs.existsSync(distIndexPath)) {
  process.exit(0);
}

// Copy public static assets (sw.js, manifest.webmanifest, icons/*.png) into dist/
const publicDir = path.join(root, "public");
if (fs.existsSync(publicDir)) {
  const copyDirRecursive = (src, dst) => {
    fs.mkdirSync(dst, { recursive: true });
    for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
      const srcPath = path.join(src, entry.name);
      const dstPath = path.join(dst, entry.name);
      if (entry.isDirectory()) {
        copyDirRecursive(srcPath, dstPath);
      } else {
        fs.copyFileSync(srcPath, dstPath);
      }
    }
  };
  copyDirRecursive(publicDir, distDir);
}

// Copy crisp 4:3 SVG country flags from flag-icons into dist/flags/ (works offline & on GitHub Pages)
const flagSrcDir = path.join(root, "node_modules", "flag-icons", "flags", "4x3");
if (fs.existsSync(flagSrcDir)) {
  const flagDstDir = path.join(distDir, "flags");
  fs.mkdirSync(flagDstDir, { recursive: true });
  for (const fname of fs.readdirSync(flagSrcDir)) {
    if (fname.endsWith(".svg")) {
      fs.copyFileSync(path.join(flagSrcDir, fname), path.join(flagDstDir, fname));
    }
  }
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

// Inject crisp 3x3 cube SVG favicon + clean default title into built dist/index.html
const faviconHref = "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='7' fill='%231565C0'/%3E%3Crect x='5' y='5' width='6.5' height='6.5' rx='1.4' fill='%23FFFFFF'/%3E%3Crect x='12.75' y='5' width='6.5' height='6.5' rx='1.4' fill='%23FFD54F'/%3E%3Crect x='20.5' y='5' width='6.5' height='6.5' rx='1.4' fill='%23EF5350'/%3E%3Crect x='5' y='12.75' width='6.5' height='6.5' rx='1.4' fill='%234CAF50'/%3E%3Crect x='12.75' y='12.75' width='6.5' height='6.5' rx='1.4' fill='%23FFFFFF'/%3E%3Crect x='20.5' y='12.75' width='6.5' height='6.5' rx='1.4' fill='%23FF9800'/%3E%3Crect x='5' y='20.5' width='6.5' height='6.5' rx='1.4' fill='%2342A5F5'/%3E%3Crect x='12.75' y='20.5' width='6.5' height='6.5' rx='1.4' fill='%234CAF50'/%3E%3Crect x='20.5' y='20.5' width='6.5' height='6.5' rx='1.4' fill='%23FFD54F'/%3E%3C/svg%3E";
let html = fs.readFileSync(distIndexPath, "utf8");
if (!html.includes('id="compresults-favicon"')) {
  const preconnectTags = [
    '<link rel="preconnect" href="https://compresults-wca-oauth.compresults.workers.dev" crossorigin />',
    '<link rel="preconnect" href="https://www.worldcubeassociation.org" crossorigin />',
    '<link rel="preconnect" href="https://live.worldcubeassociation.org" crossorigin />',
    '<link rel="manifest" href="./manifest.webmanifest" />',
    '<link rel="apple-touch-icon" href="./icons/icon-192.png" />',
    '<meta name="theme-color" content="#1565C0" />',
  ].join("");
  const favTag = `${preconnectTags}<link id="compresults-favicon" rel="icon" type="image/svg+xml" href="${faviconHref}" />`;
  html = html.includes("</head>") ? html.replace("</head>", `${favTag}</head>`) : `${favTag}${html}`;
}
if (html.includes("<title>")) {
  html = html.replace(/<title>[^<]*<\/title>/, "<title>CompResults — Live WCA Competition Results</title>");
}

// Precedence: process.env > .env.local > .env (never reads any client secret)
const fileEnv = { ...loadEnvFile(".env"), ...loadEnvFile(".env.local") };
const clientId = (process.env.VITE_WCA_OAUTH_CLIENT_ID || fileEnv.VITE_WCA_OAUTH_CLIENT_ID || "").trim();
const redirectUri = (process.env.VITE_WCA_OAUTH_REDIRECT_URI || fileEnv.VITE_WCA_OAUTH_REDIRECT_URI || "").trim();
const proxyUrl = (process.env.VITE_WCA_OAUTH_PROXY_URL || fileEnv.VITE_WCA_OAUTH_PROXY_URL || "").trim();

if (clientId || redirectUri || proxyUrl) {
  const cfg = {};
  if (clientId) {
    cfg.oauthClientId = clientId;
  }
  if (redirectUri) {
    cfg.oauthRedirectUri = redirectUri;
  }
  if (proxyUrl) {
    cfg.oauthProxyUrl = proxyUrl;
  }
  const safeJson = JSON.stringify(cfg).replace(/</g, "\\u003c");
  const scriptTag = `<script>window.__COMPRESULTS_CONFIG__=${safeJson};</script>`;
  html = html.includes("</head>")
    ? html.replace("</head>", `${scriptTag}</head>`)
    : `${scriptTag}${html}`;
}

fs.writeFileSync(distIndexPath, html, "utf8");
