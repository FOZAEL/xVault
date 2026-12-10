// SPDX-License-Identifier: AGPL-3.0-only
// Generates Chrome Web Store PNG assets for xVault at exact pixel dimensions.
// Usage: node assets/chrome-web-store/generate.mjs
// Optional: place raw app captures in assets/chrome-web-store/raw/
//   (01-vault.png, 02-autofill.png, 03-popup.png, 04-health.png, 05-passkeys.png)
//   to frame raw builds instead of the built-in faithful UI renders.

import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(__dirname, "../..");
const outDir = __dirname;
const rawDir = join(outDir, "raw");

const pwUrl = pathToFileURL(join(repoRoot, "apps/extension/node_modules/playwright/index.mjs")).href;
const { chromium } = await import(pwUrl);

const ICON_SVG = readFileSync(join(outDir, "icon.svg"), "utf8");
const WM_H_LIGHT = readFileSync(join(outDir, "wordmark-horizontal-light.svg"), "utf8");
const WM_H_DARK = readFileSync(join(outDir, "wordmark-horizontal-dark.svg"), "utf8");
const WM_S_LIGHT = readFileSync(join(outDir, "wordmark-stacked-light.svg"), "utf8");
const WM_S_DARK = readFileSync(join(outDir, "wordmark-stacked-dark.svg"), "utf8");

function rawDataUrl(name) {
  const p = join(rawDir, name);
  if (!existsSync(p)) return null;
  return `data:image/png;base64,${readFileSync(p).toString("base64")}`;
}

/** Inline xVault mark SVG (tile + architectural X + emerald core) scalable to any size. */
function markSvg(size = 32, darkSurface = false) {
  const top = darkSurface ? "#222229" : "#1c1c22";
  const bot = darkSurface ? "#131318" : "#0d0d11";
  const border = darkSurface ? "#343440" : "#2e2e38";
  const id = `g${Math.random().toString(36).slice(2, 8)}`;
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="16 16 96 96" width="${size}" height="${size}" fill="none" style="display:block;flex:none">
    <defs>
      <linearGradient id="${id}a" x1="64" y1="16" x2="64" y2="112" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stop-color="${top}"/><stop offset="100%" stop-color="${bot}"/>
      </linearGradient>
      <linearGradient id="${id}b" x1="0.5" y1="0" x2="0.5" y2="1">
        <stop offset="0%" stop-color="#34d399"/><stop offset="100%" stop-color="#059669"/>
      </linearGradient>
    </defs>
    <rect x="16" y="16" width="96" height="96" rx="22" fill="url(#${id}a)"/>
    <rect x="16.75" y="16.75" width="94.5" height="94.5" rx="21.25" stroke="${border}" stroke-width="1.5"/>
    <polygon points="37,34 51,34 60.7,48.5 52.9,57.8" fill="#fafafa"/>
    <polygon points="91,34 77,34 67.3,48.5 75.1,57.8" fill="#fafafa"/>
    <polygon points="37,94 51,94 60.7,79.5 52.9,70.2" fill="#fafafa"/>
    <polygon points="91,94 77,94 67.3,79.5 75.1,70.2" fill="#fafafa"/>
    <polygon points="64,51.5 74.5,64 64,76.5 53.5,64" fill="url(#${id}b)"/>
  </svg>`;
}

/** Crisp Lucide-style 24x24 inline icons matching the real xVault UI. */
const I = {
  layers: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 17 12 22 22 17"/><polyline points="2 12 12 17 22 12"/></svg>`,
  star: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>`,
  starFill: `<svg width="13" height="13" viewBox="0 0 24 24" fill="#fbbf24" stroke="#fbbf24" stroke-width="2"><polygon points="12 2 15.09 8.26 22 9.27 17 14.14 18.18 21.02 12 17.77 5.82 21.02 7 14.14 2 9.27 8.91 8.26 12 2"/></svg>`,
  clock: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="13" r="8"/><path d="M12 9v4l2 2"/><path d="M5 3 2 6"/><path d="m22 6-3-3"/></svg>`,
  shieldCheck: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/></svg>`,
  shieldAlert: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/></svg>`,
  key: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/></svg>`,
  terminal: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"/><line x1="12" x2="20" y1="19" y2="19"/></svg>`,
  code: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>`,
  db: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 18 0V5"/><path d="M3 12a9 3 0 0 0 18 0"/></svg>`,
  cert: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><polyline points="14 2 14 8 20 8"/><line x1="9" y1="15" x2="15" y2="15"/></svg>`,
  lock: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/></svg>`,
  search: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/></svg>`,
  plus: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14"/><path d="M12 5v14"/></svg>`,
  copy: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/></svg>`,
  users: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>`,
  chevrons: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m7 15 5 5 5-5"/><path d="m7 9 5-5 5 5"/></svg>`,
  fingerprint: `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 10a2 2 0 0 0-2 2c0 1.02-.1 2.51-.26 4"/><path d="M14 13.12c0 2.38 0 6.38-1 8.88"/><path d="M17.29 21.02c.12-.6.43-2.3.5-3.02"/><path d="M2 12a10 10 0 0 1 18-6"/><path d="M2 16h.01"/><path d="M21.8 16c.2-2 .131-5.354 0-6"/><path d="M5 19.5C5.5 18 6 15 6 12a6 6 0 0 1 .34-2"/><path d="M8.65 22c.21-.66.45-1.32.57-2"/><path d="M9 6.8a6 6 0 0 1 9 5.2v2"/></svg>`,
  repeat: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="m17 2 4 4-4 4"/><path d="M3 11v-1a4 4 0 0 1 4-4h14"/><path d="m7 22-4-4 4-4"/><path d="M21 13v1a4 4 0 0 1-4 4H3"/></svg>`,
  siren: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M7 18v-6a5 5 0 1 1 10 0v6"/><path d="M5 21a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-1a2 2 0 0 0-2-2H7a2 2 0 0 0-2 2z"/><path d="M21 12h1"/><path d="M18.5 4.5 18 5"/><path d="M2 12h1"/><path d="M12 2v1"/><path d="m4.929 4.929.707.707"/></svg>`,
  history: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8"/><path d="M3 3v5h5"/><path d="M12 7v5l4 2"/></svg>`,
  ext: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 3h6v6"/><path d="M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>`,
  wand: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 4V2"/><path d="M15 16v-2"/><path d="M8 9h2"/><path d="M20 9h2"/><path d="M17.8 11.8 19 13"/><path d="M15 9h.01"/><path d="M17.8 6.2 19 5"/><path d="m3 21 9-9"/><path d="M12.2 6.2 11 5"/></svg>`,
  refresh: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>`,
  tag: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12.586 2.586A2 2 0 0 0 11.172 2H4a2 2 0 0 0-2 2v7.172a2 2 0 0 0 .586 1.414l8.704 8.704a2.426 2.426 0 0 0 3.42 0l6.58-6.58a2.426 2.426 0 0 0 0-3.42z"/><circle cx="7.5" cy="7.5" r=".5" fill="currentColor"/></svg>`,
  check: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="20 6 9 17 4 12"/></svg>`,
  trash: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18"/><path d="M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6"/><path d="M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/></svg>`,
  x: `<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M18 6 6 18"/><path d="m6 6 12 12"/></svg>`,
  backup: `<svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><ellipse cx="12" cy="5" rx="9" ry="3"/><path d="M3 5v14a9 3 0 0 0 12 2.84"/><path d="M21 5v6"/><path d="M18 14v4h4"/><circle cx="18" cy="18" r="4"/></svg>`,
};

const BASE_CSS = `
  * { box-sizing: border-box; margin: 0; padding: 0; }
  :root {
    --sans: "Inter", "Segoe UI Variable Display", "Segoe UI Variable", "Segoe UI", -apple-system, BlinkMacSystemFont, sans-serif;
    --mono: "JetBrains Mono", "Cascadia Code", "Consolas", ui-monospace, monospace;
  }
  html, body {
    width: 100%; height: 100%;
    font-family: var(--sans);
    -webkit-font-smoothing: antialiased;
    text-rendering: geometricPrecision;
    overflow: hidden;
  }
`;

function wrapDoc(body, extraCss = "", bg = "#ffffff") {
  return `<!doctype html><html><head><meta charset="utf-8"><style>${BASE_CSS} body { background: ${bg}; } ${extraCss}</style></head><body>${body}</body></html>`;
}

/** Chrome Web Store Small Promo Tile (440x280) */
function promoSmallHtml() {
  return wrapDoc(
    `<div class="tile">
      <div class="grid"></div>
      <div class="glow"></div>
      <div class="inner">
        <div class="brand">
          ${markSvg(56, true)}
          <span class="word">xVault</span>
        </div>
        <div class="rule"></div>
        <p class="tag">Your secrets. Your server. Quantum-safe.</p>
      </div>
    </div>`,
    `
    .tile {
      position: relative; width: 440px; height: 280px;
      background: linear-gradient(155deg, #111115 0%, #09090b 65%, #08120e 100%);
      display: flex; align-items: center; justify-content: center; overflow: hidden;
    }
    .grid {
      position: absolute; inset: 0;
      background-image:
        linear-gradient(rgba(255,255,255,0.032) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255,255,255,0.032) 1px, transparent 1px);
      background-size: 28px 28px;
      mask-image: radial-gradient(ellipse 80% 80% at 50% 50%, #000 35%, transparent 100%);
    }
    .glow {
      position: absolute; width: 320px; height: 220px; right: -70px; bottom: -90px;
      background: radial-gradient(circle, rgba(16,185,129,0.22) 0%, rgba(16,185,129,0) 70%);
    }
    .inner {
      position: relative; z-index: 2;
      display: flex; flex-direction: column; align-items: center; text-align: center;
      padding: 0 28px;
    }
    .brand { display: flex; align-items: center; gap: 15px; }
    .word {
      font-size: 42px; font-weight: 650; letter-spacing: -0.035em;
      color: #fafafa; line-height: 1;
    }
    .rule {
      width: 36px; height: 2px; border-radius: 2px;
      background: linear-gradient(90deg, #34d399, #059669);
      margin: 22px 0 18px;
    }
    .tag {
      font-size: 14.5px; font-weight: 450; letter-spacing: -0.005em;
      color: #d4d4d8; line-height: 1.4;
    }
    `,
    "#09090b"
  );
}

/** Extension popup widget used inside Marquee & Screenshot 3 */
function popupCardHtml(dark = false) {
  const bg = dark ? "#0f0f13" : "#ffffff";
  const border = dark ? "#27272a" : "#e4e4e7";
  const subBg = dark ? "#18181b" : "#fafafa";
  const text = dark ? "#f4f4f5" : "#18181b";
  const muted = dark ? "#a1a1aa" : "#71717a";
  const faint = dark ? "#71717a" : "#a1a1aa";
  const btnBg = dark ? "#18181b" : "#ffffff";
  const btnHover = dark ? "#27272a" : "#f4f4f5";

  const row = (letter, hue, name, sub, hasFill = false, star = false) => `
    <div style="display:flex;align-items:center;gap:11px;padding:7px 14px;">
      <span style="width:30px;height:30px;border-radius:8px;background:${hue};color:#fff;font-size:13px;font-weight:650;display:grid;place-items:center;flex:none">${letter}</span>
      <div style="min-width:0;flex:1">
        <div style="font-size:13px;font-weight:550;color:${text};display:flex;align-items:center;gap:5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">
          ${name} ${star ? I.starFill : ""}
        </div>
        <div style="font-size:11.5px;color:${muted};white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${sub}</div>
      </div>
      ${hasFill
        ? `<span style="font-size:11.5px;font-weight:600;padding:5px 11px;border-radius:7px;background:#059669;color:#fff;flex:none">Fill</span>`
        : `<span style="color:${faint};display:grid;place-items:center">${I.ext}</span>`
      }
    </div>`;

  return `<div style="width:348px;background:${bg};border:1px solid ${border};border-radius:16px;overflow:hidden;box-shadow:0 24px 60px rgba(0,0,0,${dark ? "0.55" : "0.14"}), 0 2px 8px rgba(0,0,0,0.06);color:${text}">
    <div style="height:46px;padding:0 12px 0 14px;border-bottom:1px solid ${border};display:flex;align-items:center;gap:8px">
      ${markSvg(22, dark)}
      <span style="font-size:14.5px;font-weight:650;letter-spacing:-0.02em">xVault</span>
      <div style="margin-left:auto;display:flex;align-items:center;gap:10px;color:${muted}">
        ${I.wand}${I.plus}${I.refresh}${I.ext}${I.lock}
      </div>
    </div>
    <div style="padding:11px 12px 6px;display:flex;flex-direction:column;gap:8px">
      <div style="height:34px;border:1px solid ${border};border-radius:8px;padding:0 10px;display:flex;align-items:center;gap:8px;font-size:12.5px;font-weight:550;background:${btnBg}">
        <span style="color:${faint};display:flex">${I.layers}</span>
        <span>All workspaces</span>
        <span style="margin-left:auto;color:${faint};display:flex">${I.chevrons}</span>
      </div>
      <div style="height:34px;border:1px solid ${border};border-radius:8px;padding:0 10px;display:flex;align-items:center;gap:8px;font-size:12.5px;color:${faint};background:${subBg}">
        ${I.search} <span>Search vault</span>
      </div>
    </div>
    <div style="padding:6px 14px 3px;font-size:10.5px;font-weight:650;letter-spacing:0.06em;text-transform:uppercase;color:${faint}">For git.northwind.example</div>
    ${row("N", "#0f766e", "Northwind Git", "alex@northwind.example", true, true)}
    <div style="height:1px;background:${border};margin:4px 14px 2px"></div>
    <div style="padding:6px 14px 3px;font-size:10.5px;font-weight:650;letter-spacing:0.06em;text-transform:uppercase;color:${faint}">All items</div>
    ${row("P", "#3f3f46", "Production API Token", "API key · Engineering", false, true)}
    ${row("E", "#1d4ed8", "eu-west-1 Bastion", "SSH key · Infrastructure", false, false)}
    ${row("C", "#4338ca", "Cloudflare DNS", "alex@northwind.example · Personal", false, false)}
    ${row("R", "#6d28d9", "Release Signing Key", "PGP key · Engineering", false, false)}
    <div style="margin:6px 12px 12px;padding:9px 11px;border-radius:10px;background:${btnHover};border:1px solid ${border};display:flex;align-items:center;justify-content:space-between">
      <div>
        <div style="font-size:10px;text-transform:uppercase;letter-spacing:0.05em;color:${muted};font-weight:600">One-time code · Northwind Git</div>
        <div style="font-family:var(--mono);font-size:16px;font-weight:650;letter-spacing:0.08em;color:#10b981;margin-top:1px">482 917</div>
      </div>
      <div style="display:flex;align-items:center;gap:6px;font-size:11px;color:${muted};font-family:var(--mono)">
        <span>21s</span>
        <span style="width:26px;height:26px;border-radius:7px;border:1px solid ${border};background:${bg};display:grid;place-items:center;color:${text}">${I.copy}</span>
      </div>
    </div>
  </div>`;
}

/** Chrome Web Store Marquee Banner (1400x560) */
function promoMarqueeHtml() {
  return wrapDoc(
    `<div class="banner">
      <div class="grid"></div>
      <div class="glow1"></div>
      <div class="glow2"></div>
      <div class="left">
        <div class="brand">
          ${markSvg(46, true)}
          <span class="word">xVault</span>
        </div>
        <h1>The password vault<br>you host yourself.</h1>
        <p class="sub">Your secrets. Your server. Quantum-safe.</p>
        <div class="pills">
          <span class="pill"><span class="dot"></span>ML-KEM-768 + X25519</span>
          <span class="pill">Zero-knowledge</span>
          <span class="pill">Passkey unlock</span>
          <span class="pill">Self-hosted</span>
        </div>
      </div>
      <div class="right">
        <div class="autofill-float">
          <div style="display:flex;align-items:center;gap:7px;padding:10px 13px;border-bottom:1px solid #27272a">
            ${markSvg(18, true)}
            <span style="font-size:12px;font-weight:650;color:#fafafa">xVault</span>
            <span style="font-size:11px;color:#71717a;margin-left:2px">git.northwind.example</span>
          </div>
          <div style="display:flex;align-items:center;gap:10px;padding:10px 13px">
            <span style="width:28px;height:28px;border-radius:7px;background:#0f766e;color:#fff;font-size:12px;font-weight:650;display:grid;place-items:center">N</span>
            <div style="flex:1;min-width:0">
              <div style="font-size:12.5px;font-weight:600;color:#fafafa">Northwind Git</div>
              <div style="font-size:11px;color:#a1a1aa">alex@northwind.example</div>
            </div>
            <span style="font-size:11.5px;font-weight:600;padding:5px 12px;border-radius:7px;background:#fafafa;color:#09090b;display:flex;align-items:center;gap:5px">${I.key} Fill</span>
          </div>
        </div>
        <div class="popup-wrap">
          ${popupCardHtml(true)}
        </div>
      </div>
    </div>`,
    `
    .banner {
      position: relative; width: 1400px; height: 560px;
      background: linear-gradient(125deg, #09090b 0%, #0d0e11 55%, #071510 100%);
      display: flex; align-items: center; justify-content: space-between;
      padding: 0 72px; overflow: hidden;
    }
    .grid {
      position: absolute; inset: 0;
      background-image:
        linear-gradient(rgba(255,255,255,0.03) 1px, transparent 1px),
        linear-gradient(90deg, rgba(255,255,255,0.03) 1px, transparent 1px);
      background-size: 36px 36px;
      mask-image: linear-gradient(90deg, rgba(0,0,0,0.85) 0%, rgba(0,0,0,0.35) 60%, rgba(0,0,0,0.9) 100%);
    }
    .glow1 {
      position: absolute; width: 640px; height: 480px; right: 60px; top: -60px;
      background: radial-gradient(circle, rgba(16,185,129,0.18) 0%, rgba(16,185,129,0) 68%);
    }
    .glow2 {
      position: absolute; width: 420px; height: 320px; left: -80px; bottom: -140px;
      background: radial-gradient(circle, rgba(52,211,153,0.08) 0%, rgba(52,211,153,0) 70%);
    }
    .left { position: relative; z-index: 2; max-width: 545px; }
    .brand { display: flex; align-items: center; gap: 13px; margin-bottom: 28px; }
    .word { font-size: 30px; font-weight: 650; letter-spacing: -0.03em; color: #fafafa; }
    h1 {
      font-size: 54px; font-weight: 650; line-height: 1.07; letter-spacing: -0.035em;
      color: #fafafa; margin-bottom: 18px;
    }
    .sub { font-size: 19.5px; color: #a1a1aa; font-weight: 420; margin-bottom: 30px; }
    .pills { display: flex; flex-wrap: wrap; gap: 9px; }
    .pill {
      display: inline-flex; align-items: center; gap: 7px;
      padding: 6px 13px; border-radius: 999px;
      background: rgba(255,255,255,0.045); border: 1px solid rgba(255,255,255,0.1);
      color: #d4d4d8; font-size: 12.5px; font-family: var(--mono);
    }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: #34d399; }
    .right {
      position: relative; z-index: 2; width: 668px; height: 560px;
      display: flex; align-items: center; justify-content: flex-end;
    }
    .popup-wrap { transform: translateY(18px); }
    .autofill-float {
      position: absolute; left: 6px; top: 158px; width: 292px; z-index: 4;
      background: #141418; border: 1px solid #2e2e36; border-radius: 13px;
      box-shadow: 0 22px 48px rgba(0,0,0,0.6);
    }
    `,
    "#09090b"
  );
}

/** Shared framed screenshot shell (1280x800) */
function screenshotFrame({ dark = false, eyebrow, headline, subline, contentHtml }) {
  const bg = dark
    ? "linear-gradient(160deg, #0b0b0e 0%, #09090b 65%, #071410 100%)"
    : "linear-gradient(160deg, #fafafa 0%, #f4f4f5 70%, #ecfdf5 100%)";
  const gridColor = dark ? "rgba(255,255,255,0.028)" : "rgba(9,9,11,0.032)";
  const titleColor = dark ? "#fafafa" : "#09090b";
  const subColor = dark ? "#a1a1aa" : "#52525b";
  const eyeColor = dark ? "#34d399" : "#059669";

  return wrapDoc(
    `<div class="shot">
      <div class="bg-grid"></div>
      <header class="top">
        <div class="eyebrow">${eyebrow}</div>
        <h1>${headline}</h1>
        <p class="sub">${subline}</p>
      </header>
      <div class="stage">${contentHtml}</div>
    </div>`,
    `
    .shot {
      position: relative; width: 1280px; height: 800px;
      background: ${bg};
      display: flex; flex-direction: column; align-items: center;
      padding: 40px 56px 0; overflow: hidden;
    }
    .bg-grid {
      position: absolute; inset: 0;
      background-image:
        linear-gradient(${gridColor} 1px, transparent 1px),
        linear-gradient(90deg, ${gridColor} 1px, transparent 1px);
      background-size: 32px 32px;
      mask-image: linear-gradient(180deg, #000 0%, rgba(0,0,0,0.35) 100%);
    }
    .top {
      position: relative; z-index: 2; text-align: center;
      max-width: 820px; margin-bottom: 28px;
    }
    .eyebrow {
      font-family: var(--mono); font-size: 11.5px; font-weight: 600;
      letter-spacing: 0.11em; text-transform: uppercase; color: ${eyeColor};
      margin-bottom: 8px;
    }
    h1 {
      font-size: 40px; font-weight: 650; letter-spacing: -0.032em;
      line-height: 1.1; color: ${titleColor}; margin-bottom: 9px;
    }
    .sub {
      font-size: 16.5px; color: ${subColor}; line-height: 1.45; font-weight: 420;
    }
    .stage {
      position: relative; z-index: 2; width: 100%; flex: 1; min-height: 0;
      display: flex; align-items: stretch; justify-content: center;
    }
    `,
    dark ? "#09090b" : "#f4f4f5"
  );
}

/** Helper to render a clean browser window chrome */
function browserWindow({ url, dark = false, bodyHtml, width = 1120, height = "100%", showExtIcon = false }) {
  const winBg = dark ? "#09090b" : "#ffffff";
  const barBg = dark ? "#141418" : "#f4f4f5";
  const border = dark ? "#27272a" : "#e4e4e7";
  const urlBg = dark ? "#0b0b0e" : "#ffffff";
  const urlText = dark ? "#a1a1aa" : "#52525b";
  const hCss = typeof height === "number" ? `${height}px` : height;
  return `<div style="width:${width}px;height:${hCss};border-radius:16px 16px 0 0;border:1px solid ${border};border-bottom:0;background:${winBg};overflow:hidden;box-shadow:0 28px 80px rgba(0,0,0,${dark ? "0.65" : "0.14"}), 0 2px 10px rgba(0,0,0,0.05);display:flex;flex-direction:column">
    <div style="height:40px;flex:none;background:${barBg};border-bottom:1px solid ${border};padding:0 14px;display:flex;align-items:center;gap:12px">
      <div style="display:flex;gap:7px">
        <span style="width:11px;height:11px;border-radius:50%;background:${dark ? "#2e2e36" : "#d4d4d8"}"></span>
        <span style="width:11px;height:11px;border-radius:50%;background:${dark ? "#2e2e36" : "#d4d4d8"}"></span>
        <span style="width:11px;height:11px;border-radius:50%;background:${dark ? "#2e2e36" : "#d4d4d8"}"></span>
      </div>
      <div style="flex:1;max-width:440px;margin:0 auto;height:26px;border-radius:7px;background:${urlBg};border:1px solid ${border};display:flex;align-items:center;justify-content:center;gap:6px;font-size:12px;color:${urlText};font-family:var(--mono)">
        <span style="color:#10b981;display:flex;transform:scale(0.8)">${I.lock}</span>
        <span>${url}</span>
      </div>
      <div style="width:68px;display:flex;justify-content:flex-end;align-items:center;gap:8px">
        ${showExtIcon ? `<span style="padding:3px;border-radius:6px;background:${dark ? "rgba(52,211,153,0.14)" : "rgba(5,150,105,0.12)"};outline:1.5px solid #10b981">${markSvg(18, dark)}</span>` : ""}
      </div>
    </div>
    <div style="flex:1;min-height:0;position:relative;display:flex">${bodyHtml}</div>
  </div>`;
}

/** Screenshot 1: Web Vault — "Your vault, your server" */
function shot01VaultHtml() {
  const raw = rawDataUrl("01-vault.png");
  const contentHtml = raw
    ? browserWindow({ url: "vault.northwind.example", bodyHtml: `<img src="${raw}" style="width:100%;height:100%;object-fit:cover;object-position:top">` })
    : browserWindow({
        url: "vault.northwind.example",
        bodyHtml: `
        <aside style="width:224px;flex:none;border-right:1px solid #e4e4e7;background:#ffffff;padding:16px 12px;display:flex;flex-direction:column;gap:4px">
          <div style="display:flex;align-items:center;gap:9px;padding:0 6px 14px">
            ${markSvg(26, false)}
            <span style="font-size:16px;font-weight:650;letter-spacing:-0.025em;color:#09090b">xVault</span>
          </div>
          <div style="height:34px;border:1px solid #e4e4e7;border-radius:8px;padding:0 10px;display:flex;align-items:center;gap:8px;font-size:13px;font-weight:550;color:#18181b;margin-bottom:8px">
            <span style="color:#71717a;display:flex">${I.users}</span>
            <span>Engineering</span>
            <span style="margin-left:auto;color:#a1a1aa;display:flex">${I.chevrons}</span>
          </div>
          ${[
            [I.layers, "All items", "38", true],
            [I.star, "Favorites", "6", false],
            [I.clock, "Expiring soon", "2", false, "#d97706"],
            [I.shieldCheck, "Health", "", false, "#059669"],
          ].map(([ic, label, cnt, active, tone]) => `
            <div style="display:flex;align-items:center;gap:9px;padding:7px 9px;border-radius:8px;font-size:13px;${active ? "background:#f4f4f5;font-weight:600;color:#09090b" : "color:#52525b"}">
              <span style="display:flex;color:${tone || (active ? "#18181b" : "#71717a")}">${ic}</span>
              <span style="flex:1">${label}</span>
              <span style="font-size:11.5px;color:#a1a1aa;font-variant-numeric:tabular-nums">${cnt}</span>
            </div>`).join("")}
          <div style="font-size:10.5px;font-weight:650;text-transform:uppercase;letter-spacing:0.07em;color:#a1a1aa;padding:14px 9px 4px">Types</div>
          ${[
            [I.key, "Logins", "14"],
            [I.code, "API keys", "9"],
            [I.terminal, "SSH keys", "6"],
            [I.db, "Databases", "5"],
            [I.cert, "Certificates", "4"],
          ].map(([ic, label, cnt]) => `
            <div style="display:flex;align-items:center;gap:9px;padding:6px 9px;border-radius:8px;font-size:13px;color:#52525b">
              <span style="display:flex;color:#71717a">${ic}</span>
              <span style="flex:1">${label}</span>
              <span style="font-size:11.5px;color:#a1a1aa">${cnt}</span>
            </div>`).join("")}
          <div style="margin-top:auto;border-top:1px solid #e4e4e7;padding-top:10px">
            <div style="font-size:11.5px;color:#71717a;padding:0 9px 6px">alex@northwind.example</div>
            <div style="display:flex;align-items:center;gap:8px;padding:6px 9px;font-size:12.5px;color:#52525b">${I.shieldCheck} Security</div>
            <div style="display:flex;align-items:center;gap:8px;padding:6px 9px;font-size:12.5px;color:#52525b">${I.lock} Lock</div>
          </div>
        </aside>

        <section style="width:296px;flex:none;border-right:1px solid #e4e4e7;background:#fafafa;display:flex;flex-direction:column">
          <div style="padding:12px;display:flex;gap:8px">
            <div style="flex:1;height:36px;border-radius:8px;border:1px solid #e4e4e7;background:#fff;padding:0 10px;display:flex;align-items:center;gap:8px;font-size:13px;color:#a1a1aa">
              ${I.search} Search vault
            </div>
            <div style="width:36px;height:36px;border-radius:8px;background:#18181b;color:#fff;display:grid;place-items:center">${I.plus}</div>
          </div>
          <div style="padding:0 14px 8px;display:flex;justify-content:space-between;font-size:11.5px;color:#71717a">
            <span>38 items</span><span>Sort: Name</span>
          </div>
          <div style="padding:0 8px;display:flex;flex-direction:column;gap:2px">
            ${[
              [I.key, "Northwind Git", "alex@northwind.example", true, true],
              [I.code, "Stripe Live Webhook", "API key · #billing", false, true],
              [I.terminal, "eu-west-1 Bastion", "ed25519 · #infra", false, false],
              [I.db, "Primary Postgres", "db.internal:5432", false, false],
              [I.cert, "Internal CA Root", "Expires in 42 days", false, false],
              [I.code, "Cloudflare DNS Token", "API key · #edge", false, false],
              [I.key, "Grafana Ops", "ops@northwind.example", false, false],
            ].map(([ic, name, sub, sel, fav]) => `
              <div style="display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:9px;${sel ? "background:#e4e4e7;background:rgba(24,24,27,0.07)" : ""}">
                <span style="width:34px;height:34px;border-radius:8px;border:1px solid #e4e4e7;background:#fff;display:grid;place-items:center;color:#52525b;flex:none">${ic}</span>
                <div style="min-width:0;flex:1">
                  <div style="font-size:13px;font-weight:550;color:#09090b;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${name}</div>
                  <div style="font-size:11.5px;color:#71717a;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${sub}</div>
                </div>
                ${fav ? I.starFill : ""}
              </div>`).join("")}
          </div>
        </section>

        <main style="flex:1;background:#ffffff;padding:28px 34px;overflow:hidden">
          <div style="display:flex;align-items:flex-start;gap:14px;margin-bottom:22px">
            <div style="width:44px;height:44px;border-radius:11px;border:1px solid #e4e4e7;background:#fafafa;display:grid;place-items:center;color:#18181b">${I.key}</div>
            <div style="flex:1">
              <div style="font-size:20px;font-weight:650;letter-spacing:-0.02em;color:#09090b">Northwind Git</div>
              <div style="display:flex;align-items:center;gap:7px;margin-top:5px;font-size:12.5px;color:#71717a">
                <span>Login</span>
                <span style="padding:2px 8px;border-radius:999px;background:#f4f4f5;color:#52525b;font-size:11.5px;font-weight:500">#engineering</span>
                <span style="padding:2px 8px;border-radius:999px;background:#ecfdf5;color:#047857;font-size:11.5px;font-weight:550">ML-KEM-768</span>
              </div>
            </div>
            <div style="display:flex;gap:6px">
              <span style="height:32px;padding:0 12px;border-radius:8px;border:1px solid #e4e4e7;font-size:12.5px;font-weight:550;color:#18181b;display:flex;align-items:center;gap:6px">${I.history} History</span>
              <span style="height:32px;padding:0 13px;border-radius:8px;background:#18181b;color:#fff;font-size:12.5px;font-weight:550;display:flex;align-items:center">Edit</span>
            </div>
          </div>

          <div style="border:1px solid #e4e4e7;border-radius:12px;overflow:hidden">
            ${[
              ["Username", "alex@northwind.example", false],
              ["Password", "••••••••••••••••••••••••", true],
              ["Website", "https://git.northwind.example", false, "#059669"],
            ].map(([k, v, mono, col]) => `
              <div style="display:flex;align-items:center;justify-content:space-between;padding:13px 18px;border-bottom:1px solid #f4f4f5">
                <div>
                  <div style="font-size:11.5px;color:#71717a;margin-bottom:2px">${k}</div>
                  <div style="font-size:13.5px;${mono ? "font-family:var(--mono);letter-spacing:0.12em;color:#52525b" : `color:${col || "#18181b"}`}">${v}</div>
                </div>
                <span style="width:30px;height:30px;border-radius:7px;display:grid;place-items:center;color:#71717a">${I.copy}</span>
              </div>`).join("")}
            <div style="display:flex;align-items:center;justify-content:space-between;padding:13px 18px">
              <div>
                <div style="font-size:11.5px;color:#71717a;margin-bottom:2px">One-time password (TOTP)</div>
                <div style="display:flex;align-items:center;gap:12px">
                  <span style="font-family:var(--mono);font-size:18px;font-weight:650;letter-spacing:0.1em;color:#059669">482 917</span>
                  <span style="font-size:11.5px;font-family:var(--mono);color:#71717a;padding:2px 7px;border-radius:6px;background:#f4f4f5">21s</span>
                </div>
              </div>
              <span style="width:30px;height:30px;border-radius:7px;display:grid;place-items:center;color:#71717a">${I.copy}</span>
            </div>
          </div>

          <div style="margin-top:16px;padding:13px 16px;border-radius:11px;background:#fafafa;border:1px solid #f4f4f5;display:flex;align-items:center;justify-content:space-between;font-size:12px;color:#71717a">
            <span>Encrypted on this device · XChaCha20-Poly1305 + X-Wing</span>
            <span style="font-family:var(--mono);color:#059669;font-weight:600">Synced</span>
          </div>
        </main>`,
      });

  return screenshotFrame({
    dark: false,
    eyebrow: "SELF-HOSTED · ZERO-KNOWLEDGE",
    headline: "Your vault, your server",
    subline: "Store logins, API keys, SSH keys and certificates on infrastructure you control.",
    contentHtml,
  });
}

/** Screenshot 2: Autofill Panel — "One-click autofill" */
function shot02AutofillHtml() {
  const raw = rawDataUrl("02-autofill.png");
  const contentHtml = raw
    ? browserWindow({ url: "git.northwind.example/login", dark: true, showExtIcon: true, bodyHtml: `<img src="${raw}" style="width:100%;height:100%;object-fit:cover;object-position:top">` })
    : browserWindow({
        url: "git.northwind.example/login",
        dark: true,
        showExtIcon: true,
        bodyHtml: `
        <div style="flex:1;background:radial-gradient(circle at 35% 30%, #14161c 0%, #09090b 75%);position:relative;display:flex;align-items:center;justify-content:center;padding:32px">
          <!-- Mock target site login card -->
          <div style="width:410px;background:#111115;border:1px solid #27272a;border-radius:16px;padding:30px 32px;box-shadow:0 24px 60px rgba(0,0,0,0.5)">
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:22px">
              <span style="width:32px;height:32px;border-radius:8px;background:#0f766e;color:#fff;font-weight:700;font-size:14px;display:grid;place-items:center">N</span>
              <div>
                <div style="font-size:15px;font-weight:600;color:#fafafa">Northwind Git</div>
                <div style="font-size:12px;color:#71717a">Sign in to your developer account</div>
              </div>
            </div>
            <div style="margin-bottom:14px">
              <div style="font-size:12px;color:#a1a1aa;margin-bottom:6px;font-weight:500">Email address</div>
              <div style="height:40px;border-radius:9px;border:1.5px solid #10b981;background:#09090b;padding:0 12px;display:flex;align-items:center;justify-content:space-between;box-shadow:0 0 0 4px rgba(16,185,129,0.14)">
                <span style="font-size:13.5px;color:#fafafa">alex@northwind.example</span>
                <span style="padding:2px;border-radius:5px">${markSvg(20, true)}</span>
              </div>
            </div>
            <div style="margin-bottom:20px">
              <div style="font-size:12px;color:#a1a1aa;margin-bottom:6px;font-weight:500">Password</div>
              <div style="height:40px;border-radius:9px;border:1px solid #27272a;background:#09090b;padding:0 12px;display:flex;align-items:center;justify-content:space-between">
                <span style="font-family:var(--mono);font-size:13.5px;letter-spacing:0.14em;color:#d4d4d8">••••••••••••••••••</span>
                <span style="opacity:0.7">${markSvg(18, true)}</span>
              </div>
            </div>
            <div style="height:40px;border-radius:9px;background:#fafafa;color:#09090b;font-size:13.5px;font-weight:600;display:grid;place-items:center">Sign in</div>
            <div style="margin-top:14px;text-align:center;font-size:11.5px;color:#71717a">Press <span style="font-family:var(--mono);padding:1px 6px;border-radius:4px;border:1px solid #27272a;color:#a1a1aa">Ctrl+Shift+L</span> anytime to fill</div>
          </div>

          <!-- Real xVault top-right floating autofill panel (frame.html#panel) -->
          <div style="position:absolute;top:24px;right:28px;width:336px;background:#111115;border:1px solid #2e2e38;border-radius:14px;overflow:hidden;box-shadow:0 24px 64px rgba(0,0,0,0.68), 0 0 0 1px rgba(52,211,153,0.15)">
            <div style="height:44px;padding:0 14px;border-bottom:1px solid #27272a;display:flex;align-items:center;gap:8px">
              ${markSvg(20, true)}
              <span style="font-size:13px;font-weight:650;color:#fafafa">xVault</span>
              <span style="font-size:11.5px;color:#71717a;margin-left:2px;font-family:var(--mono)">git.northwind.example</span>
              <span style="margin-left:auto;color:#71717a;display:flex">${I.x}</span>
            </div>
            <div style="padding:8px">
              <div style="display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:10px;background:#18181d">
                <span style="width:32px;height:32px;border-radius:8px;background:#0f766e;color:#fff;font-size:13px;font-weight:650;display:grid;place-items:center;flex:none">N</span>
                <div style="min-width:0;flex:1">
                  <div style="font-size:13px;font-weight:600;color:#fafafa">Northwind Git</div>
                  <div style="font-size:11.5px;color:#a1a1aa">alex@northwind.example</div>
                </div>
                <span style="height:30px;padding:0 12px;border-radius:7px;background:#10b981;color:#052e22;font-size:12px;font-weight:700;display:flex;align-items:center;gap:5px">${I.key} Fill</span>
              </div>
              <div style="display:flex;align-items:center;gap:10px;padding:9px 10px;border-radius:10px">
                <span style="width:32px;height:32px;border-radius:8px;background:#3f3f46;color:#fff;font-size:13px;font-weight:650;display:grid;place-items:center;flex:none">R</span>
                <div style="min-width:0;flex:1">
                  <div style="font-size:13px;font-weight:550;color:#e4e4e7">Release Bot</div>
                  <div style="font-size:11.5px;color:#71717a">ci-release@northwind.example</div>
                </div>
                <span style="height:30px;padding:0 12px;border-radius:7px;border:1px solid #2e2e36;background:#18181b;color:#d4d4d8;font-size:12px;font-weight:550;display:flex;align-items:center;gap:5px">${I.key} Fill</span>
              </div>
            </div>
          </div>

          <!-- Subtle save prompt badge bottom-right -->
          <div style="position:absolute;bottom:26px;right:28px;display:flex;align-items:center;gap:9px;padding:10px 14px;border-radius:11px;background:#111115;border:1px solid #27272a;font-size:12px;color:#a1a1aa">
            <span style="color:#34d399;display:flex">${I.shieldCheck}</span>
            <span>Exact-site match verified · Refuses cross-origin iframes</span>
          </div>
        </div>`,
      });

  return screenshotFrame({
    dark: true,
    eyebrow: "BROWSER EXTENSION · IN-PAGE FILL",
    headline: "One-click autofill",
    subline: "Fills credentials only on the site they belong to, with isolated iframe protection.",
    contentHtml,
  });
}

/** Screenshot 3: Extension Popup + Post-Quantum — "Post-quantum encryption" */
function shot03PopupHtml() {
  const raw = rawDataUrl("03-popup.png");
  const popupBlock = raw
    ? `<img src="${raw}" style="width:360px;height:520px;border-radius:16px;border:1px solid #e4e4e7;box-shadow:0 24px 60px rgba(0,0,0,0.14);object-fit:cover">`
    : popupCardHtml(false);

  const specCard = (title, value, desc) => `
    <div style="padding:18px 20px;border-radius:14px;background:#ffffff;border:1px solid #e4e4e7;box-shadow:0 6px 20px rgba(0,0,0,0.03)">
      <div style="display:flex;align-items:center;justify-content:space-between;margin-bottom:5px">
        <span style="font-size:13.5px;font-weight:650;color:#09090b">${title}</span>
        <span style="font-family:var(--mono);font-size:11.5px;font-weight:600;padding:2px 8px;border-radius:999px;background:#ecfdf5;color:#047857">${value}</span>
      </div>
      <p style="font-size:13px;color:#52525b;line-height:1.45">${desc}</p>
    </div>`;

  const contentHtml = `
    <div style="width:1080px;display:flex;align-items:flex-start;justify-content:space-between;gap:48px;padding-top:4px">
      <div style="flex:1;display:flex;flex-direction:column;gap:14px;padding-top:10px">
        ${specCard("Hybrid post-quantum key exchange", "X-Wing · ML-KEM-768", "Combines NIST ML-KEM-768 with X25519 so workspace and item keys resist harvest-now, decrypt-later attacks.")}
        ${specCard("Authenticated item encryption", "XChaCha20-Poly1305", "Every secret, note and attachment is encrypted on your device before a single byte leaves the browser.")}
        ${specCard("Memory-hard key stretching", "Argon2id · 256 MiB", "Your master password never leaves your device. Keys live only in session memory and wipe on lock.")}
        ${specCard("Sealed server architecture", "Shamir 2-of-3", "Server restarts leave the backend sealed with zero keys in memory until you unseal it with your key shares.")}
      </div>
      <div style="flex:none;position:relative">
        <div style="margin-bottom:10px;display:flex;align-items:center;justify-content:flex-end;gap:8px">
          <span style="font-size:11.5px;color:#71717a;font-family:var(--mono)">Chrome toolbar popup</span>
          <span style="padding:4px;border-radius:8px;background:#ffffff;border:1px solid #d4d4d8;box-shadow:0 2px 6px rgba(0,0,0,0.06)">${markSvg(20, false)}</span>
        </div>
        ${popupBlock}
      </div>
    </div>`;

  return screenshotFrame({
    dark: false,
    eyebrow: "ZERO-KNOWLEDGE ARCHITECTURE",
    headline: "Post-quantum encryption",
    subline: "Modern cryptography verified by cross-language test vectors — built for the long haul.",
    contentHtml,
  });
}

/** Screenshot 4: Health & Secret Types — "Workspaces for every secret type" */
function shot04HealthHtml() {
  const raw = rawDataUrl("04-health.png");
  const contentHtml = raw
    ? browserWindow({ url: "vault.northwind.example", bodyHtml: `<img src="${raw}" style="width:100%;height:100%;object-fit:cover;object-position:top">` })
    : browserWindow({
        url: "vault.northwind.example",
        bodyHtml: `
        <aside style="width:232px;flex:none;border-right:1px solid #e4e4e7;background:#ffffff;padding:16px 12px;display:flex;flex-direction:column;gap:4px">
          <div style="display:flex;align-items:center;gap:9px;padding:0 6px 14px">
            ${markSvg(26, false)}
            <span style="font-size:16px;font-weight:650;letter-spacing:-0.025em;color:#09090b">xVault</span>
          </div>
          <div style="height:34px;border:1px solid #e4e4e7;border-radius:8px;padding:0 10px;display:flex;align-items:center;gap:8px;font-size:13px;font-weight:550;color:#18181b;margin-bottom:8px">
            <span style="color:#71717a;display:flex">${I.users}</span>
            <span>Engineering</span>
            <span style="margin-left:auto;color:#a1a1aa;display:flex">${I.chevrons}</span>
          </div>
          ${[
            [I.layers, "All items", "49", false],
            [I.star, "Favorites", "8", false],
            [I.clock, "Expiring soon", "2", false, "#d97706"],
            [I.shieldAlert, "Health", "3", true, "#d97706"],
          ].map(([ic, label, cnt, active, tone]) => `
            <div style="display:flex;align-items:center;gap:9px;padding:7px 9px;border-radius:8px;font-size:13px;${active ? "background:#f4f4f5;font-weight:600;color:#09090b" : "color:#52525b"}">
              <span style="display:flex;color:${tone || "#71717a"}">${ic}</span>
              <span style="flex:1">${label}</span>
              <span style="font-size:11.5px;color:${active ? "#b45309" : "#a1a1aa"};font-weight:${active ? "650" : "450"}">${cnt}</span>
            </div>`).join("")}
          <div style="font-size:10.5px;font-weight:650;text-transform:uppercase;letter-spacing:0.07em;color:#a1a1aa;padding:14px 9px 4px">Secret types</div>
          ${[
            [I.key, "Logins", "18"],
            [I.code, "API keys", "9"],
            [I.terminal, "SSH keys", "6"],
            [I.db, "Databases", "5"],
            [I.cert, "Certificates", "4"],
            [I.lock, "Env secrets", "7"],
          ].map(([ic, label, cnt]) => `
            <div style="display:flex;align-items:center;gap:9px;padding:6px 9px;border-radius:8px;font-size:13px;color:#52525b">
              <span style="display:flex;color:#71717a">${ic}</span>
              <span style="flex:1">${label}</span>
              <span style="font-size:11.5px;color:#a1a1aa">${cnt}</span>
            </div>`).join("")}
          <div style="font-size:10.5px;font-weight:650;text-transform:uppercase;letter-spacing:0.07em;color:#a1a1aa;padding:12px 9px 4px">Tags</div>
          <div style="display:flex;flex-wrap:wrap;gap:5px;padding:2px 9px">
            ${["prod", "infra", "billing", "eu-west"].map(t => `<span style="font-size:11.5px;padding:2px 8px;border-radius:999px;background:#f4f4f5;color:#52525b">#${t}</span>`).join("")}
          </div>
        </aside>

        <section style="width:270px;flex:none;border-right:1px solid #e4e4e7;background:#fafafa;padding:14px 10px;display:flex;flex-direction:column;gap:4px">
          <div style="padding:2px 8px 8px;font-size:12px;font-weight:600;color:#52525b">Flagged items · 3</div>
          ${[
            [I.key, "Staging Registry", "Reused"],
            [I.terminal, "Legacy Build Host", "SSH keys · Short RSA"],
            [I.cert, "API TLS Wildcard", "Expiring · 12 days"],
          ].map(([ic, name, issue]) => `
            <div style="display:flex;align-items:center;gap:10px;padding:10px;border-radius:10px;background:#ffffff;border:1px solid #e4e4e7">
              <span style="width:34px;height:34px;border-radius:8px;background:#fafafa;border:1px solid #e4e4e7;display:grid;place-items:center;color:#52525b;flex:none">${ic}</span>
              <div style="min-width:0;flex:1">
                <div style="font-size:13px;font-weight:550;color:#09090b">${name}</div>
                <div style="font-size:11.5px;color:#b45309;font-weight:500">${issue}</div>
              </div>
            </div>`).join("")}
          <div style="margin-top:auto;padding:12px;border-radius:10px;background:#ecfdf5;border:1px solid #a7f3d0;font-size:12px;color:#065f46;line-height:1.45">
            <strong>46 of 49 items healthy</strong><br>
            Audit runs locally in your browser; plaintext secrets never leave this device.
          </div>
        </section>

        <main style="flex:1;background:#ffffff;padding:28px 32px;display:flex;flex-direction:column;gap:20px">
          <div style="display:flex;align-items:flex-start;gap:14px">
            <div style="width:44px;height:44px;border-radius:12px;background:#fef3c7;color:#b45309;display:grid;place-items:center;flex:none">${I.shieldAlert}</div>
            <div>
              <div style="font-size:20px;font-weight:650;letter-spacing:-0.02em;color:#09090b">Vault health</div>
              <div style="font-size:13.5px;color:#71717a;margin-top:3px">3 items need attention. Checks run on this device; your passwords never leave it.</div>
            </div>
          </div>

          <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px">
            ${[
              [I.siren, "Breached", "0", "#059669"],
              [I.repeat, "Reused", "1", "#dc2626"],
              [I.key, "Weak", "0", "#18181b"],
              [I.terminal, "SSH keys", "1", "#d97706"],
              [I.clock, "Expiring", "1", "#d97706"],
              [I.history, "Old", "0", "#18181b"],
            ].map(([ic, title, num, col]) => `
              <div style="border:1px solid #e4e4e7;border-radius:12px;padding:14px 16px;background:${num === "0" ? "#fafafa" : "#ffffff"}">
                <div style="display:flex;align-items:center;gap:7px;font-size:12.5px;color:#71717a">${ic} ${title}</div>
                <div style="margin-top:8px;font-size:26px;font-weight:650;font-variant-numeric:tabular-nums;color:${col}">${num}</div>
              </div>`).join("")}
          </div>

          <div style="border:1px solid #e4e4e7;border-radius:12px;padding:16px 18px;display:flex;align-items:center;gap:14px">
            <span style="color:#71717a;display:flex">${I.siren}</span>
            <div style="flex:1">
              <div style="font-size:13.5px;font-weight:600;color:#09090b">Breached passwords</div>
              <div style="font-size:12.5px;color:#71717a;margin-top:2px;line-height:1.45">Checked just now via k-anonymity (5-character SHA-1 prefix through your server). Passwords are never sent.</div>
            </div>
            <span style="height:32px;padding:0 13px;border-radius:8px;border:1px solid #e4e4e7;font-size:12.5px;font-weight:550;color:#18181b;display:flex;align-items:center;flex:none">Check again</span>
          </div>
        </main>`,
      });

  return screenshotFrame({
    dark: false,
    eyebrow: "14 SECRET TYPES · LOCAL AUDIT",
    headline: "Workspaces for every secret type",
    subline: "Organize logins, API keys, SSH keys and certificates — with on-device health checks.",
    contentHtml,
  });
}

/** Screenshot 5: Passkeys & YubiKey Unlock — "Passkey and YubiKey unlock" */
function shot05PasskeysHtml() {
  const raw = rawDataUrl("05-passkeys.png");
  const contentHtml = raw
    ? browserWindow({ url: "vault.northwind.example", dark: true, bodyHtml: `<img src="${raw}" style="width:100%;height:100%;object-fit:cover;object-position:top">` })
    : `
    <div style="width:1120px;height:100%;display:flex;align-items:stretch;gap:28px">
      <!-- Web Vault Security -> Passkeys window (dark mode) -->
      <div style="flex:1;min-width:0;height:100%">
        ${browserWindow({
          url: "vault.northwind.example",
          dark: true,
          width: 748,
          height: "100%",
          bodyHtml: `
          <div style="flex:1;background:#09090b;padding:28px 32px;color:#f4f4f5;display:flex;flex-direction:column;gap:20px">
            <div style="display:flex;align-items:center;gap:11px">
              <span style="color:#34d399;display:flex">${I.shieldCheck}</span>
              <span style="font-size:20px;font-weight:650;letter-spacing:-0.02em">Security</span>
            </div>
            <div style="display:flex;gap:4px;border-bottom:1px solid #27272a">
              <div style="display:flex;align-items:center;gap:7px;padding:0 14px 10px;font-size:13.5px;color:#71717a">${I.history} Activity</div>
              <div style="display:flex;align-items:center;gap:7px;padding:0 14px 10px;font-size:13.5px;font-weight:600;color:#fafafa;border-bottom:2px solid #fafafa;margin-bottom:-1px">${I.fingerprint} Passkeys</div>
              <div style="display:flex;align-items:center;gap:7px;padding:0 14px 10px;font-size:13.5px;color:#71717a">${I.backup} Backups</div>
            </div>
            <p style="font-size:13.5px;color:#a1a1aa;line-height:1.55">
              Unlock with a YubiKey, Windows Hello, Touch ID or a phone instead of typing your master password. The passkey's WebAuthn PRF secret unwraps your keys locally; the server never sees it.
            </p>
            <div style="border:1px solid #27272a;border-radius:12px;overflow:hidden;background:#111115">
              ${[
                ["YubiKey 5C NFC", "Added Oct 14, 2026 · last used 4 minutes ago", "Hardware key"],
                ["Windows Hello (Workstation)", "Added Oct 14, 2026 · last used today", "Platform"],
                ["Touch ID (Laptop)", "Added Nov 2, 2026 · last used yesterday", "Platform"],
              ].map(([name, meta, kind], idx) => `
                <div style="display:flex;align-items:center;gap:13px;padding:14px 16px;${idx < 2 ? "border-bottom:1px solid #222228" : ""}">
                  <span style="width:34px;height:34px;border-radius:9px;background:#18181f;border:1px solid #27272a;display:grid;place-items:center;color:#34d399;flex:none">${I.key}</span>
                  <div style="flex:1;min-width:0">
                    <div style="font-size:14px;font-weight:550;color:#fafafa">${name}</div>
                    <div style="font-size:12px;color:#71717a;margin-top:2px">${meta}</div>
                  </div>
                  <span style="font-size:11.5px;padding:3px 9px;border-radius:999px;background:#18181f;border:1px solid #27272a;color:#a1a1aa">${kind}</span>
                  <span style="color:#71717a;padding-left:4px">${I.trash}</span>
                </div>`).join("")}
            </div>
            <div style="display:flex;align-items:center;gap:12px">
              <span style="height:38px;padding:0 16px;border-radius:9px;background:#fafafa;color:#09090b;font-size:13.5px;font-weight:600;display:inline-flex;align-items:center;gap:7px">${I.plus} Add a passkey</span>
              <span style="font-size:12px;color:#71717a">Works in both the web vault and Chrome extension</span>
            </div>
          </div>`,
        })}
      </div>

      <!-- Companion Dark Mode Extension Unlock popup -->
      <div style="width:344px;flex:none;align-self:flex-start;background:#111115;border:1px solid #2e2e38;border-radius:16px;overflow:hidden;box-shadow:0 28px 70px rgba(0,0,0,0.65);margin-top:16px">
        <div style="height:46px;padding:0 14px;border-bottom:1px solid #27272a;display:flex;align-items:center;gap:8px">
          ${markSvg(22, true)}
          <span style="font-size:14px;font-weight:650;color:#fafafa">xVault</span>
          <span style="margin-left:auto;font-size:11.5px;color:#71717a;font-family:var(--mono)">vault.northwind.example</span>
        </div>
        <div style="padding:26px 22px 24px">
          <div style="display:flex;flex-direction:column;align-items:center;text-align:center;margin-bottom:20px">
            <span style="width:46px;height:46px;border-radius:50%;background:#18181f;border:1px solid #27272a;display:grid;place-items:center;color:#a1a1aa;margin-bottom:10px">${I.lock}</span>
            <div style="font-size:16px;font-weight:650;color:#fafafa">Your vault is locked</div>
          </div>
          <div style="margin-bottom:12px">
            <div style="font-size:12px;color:#a1a1aa;margin-bottom:5px">Email</div>
            <div style="height:36px;border-radius:8px;border:1px solid #27272a;background:#09090b;padding:0 11px;display:flex;align-items:center;font-size:13px;color:#e4e4e7">alex@northwind.example</div>
          </div>
          <div style="margin-bottom:14px">
            <div style="font-size:12px;color:#a1a1aa;margin-bottom:5px">Master password</div>
            <div style="height:36px;border-radius:8px;border:1px solid #27272a;background:#09090b;padding:0 11px;display:flex;align-items:center;font-size:13px;color:#52525b">Enter master password</div>
          </div>
          <div style="height:38px;border-radius:8px;background:#27272a;color:#a1a1aa;font-size:13px;font-weight:600;display:grid;place-items:center;margin-bottom:10px">Unlock</div>
          <div style="height:40px;border-radius:9px;background:#10b981;color:#052e22;font-size:13.5px;font-weight:700;display:flex;align-items:center;justify-content:center;gap:8px;box-shadow:0 0 0 4px rgba(16,185,129,0.2)">
            ${I.fingerprint} Unlock with a passkey
          </div>
          <p style="margin-top:14px;text-align:center;font-size:11px;color:#71717a;line-height:1.45">
            Your password and passkey PRF secret never leave this device.
          </p>
        </div>
      </div>
    </div>`;

  return screenshotFrame({
    dark: true,
    eyebrow: "HARDWARE-BACKED · ZERO-KNOWLEDGE",
    headline: "Passkey and YubiKey unlock",
    subline: "Unlock the web vault and extension with a YubiKey, Windows Hello or Touch ID.",
    contentHtml,
  });
}

/** Brand & Toolbar Legibility Preview Sheet (for designer/owner review) */
function brandSheetHtml() {
  const pngData = (f) => `data:image/png;base64,${readFileSync(join(outDir, f)).toString("base64")}`;
  const iconMap = { 128: pngData("icon-128.png"), 48: pngData("icon-48.png"), 32: pngData("icon-32.png"), 16: pngData("icon-16.png") };
  const wmHL = `data:image/svg+xml;base64,${Buffer.from(WM_H_LIGHT).toString("base64")}`;
  const wmHD = `data:image/svg+xml;base64,${Buffer.from(WM_H_DARK).toString("base64")}`;
  const wmSL = `data:image/svg+xml;base64,${Buffer.from(WM_S_LIGHT).toString("base64")}`;
  const wmSD = `data:image/svg+xml;base64,${Buffer.from(WM_S_DARK).toString("base64")}`;

  return wrapDoc(
    `<div style="width:1280px;height:760px;background:#f4f4f5;padding:36px 44px;display:flex;flex-direction:column;gap:24px">
      <div style="display:flex;align-items:baseline;justify-content:space-between">
        <div>
          <div style="font-family:var(--mono);font-size:11px;font-weight:650;letter-spacing:0.1em;text-transform:uppercase;color:#059669">XVAULT BRAND &amp; ICON SHEET</div>
          <div style="font-size:24px;font-weight:650;letter-spacing:-0.025em;color:#09090b;margin-top:4px">App icon scale test &amp; SVG wordmarks</div>
        </div>
        <div style="font-family:var(--mono);font-size:12px;color:#71717a">Palette: #09090b · #fafafa · #10b981 / #059669</div>
      </div>

      <div style="display:grid;grid-template-columns:1fr 1fr;gap:20px">
        <!-- Light surface -->
        <div style="background:#ffffff;border:1px solid #e4e4e7;border-radius:16px;padding:24px;display:flex;flex-direction:column;gap:20px">
          <div style="font-size:12px;font-weight:600;color:#71717a;text-transform:uppercase;letter-spacing:0.06em">Light Mode · Rendered PNG Icons &amp; Toolbar</div>
          <div style="display:flex;align-items:flex-end;gap:24px">
            ${[128, 48, 32, 16].map(s => `
              <div style="display:flex;flex-direction:column;align-items:center;gap:8px">
                <div style="border:1px dashed #d4d4d8;background:repeating-conic-gradient(#f4f4f5 0% 25%, #ffffff 0% 50%) 50% / 12px 12px;display:grid;place-items:center">
                  <img src="${iconMap[s]}" width="${s}" height="${s}" style="display:block;image-rendering:${s <= 32 ? "pixelated" : "auto"}">
                </div>
                <span style="font-family:var(--mono);font-size:11px;color:#71717a">${s}px</span>
              </div>`).join("")}
          </div>
          <!-- Simulated Chrome light toolbar -->
          <div style="height:38px;border-radius:10px;background:#f1f3f4;border:1px solid #dadce0;padding:0 12px;display:flex;align-items:center;gap:10px">
            <div style="flex:1;height:24px;border-radius:999px;background:#ffffff;border:1px solid #e0e0e0;padding:0 12px;display:flex;align-items:center;font-size:11.5px;color:#5f6368;font-family:var(--mono)">https://git.northwind.example</div>
            <img src="${iconMap[16]}" width="16" height="16" style="display:block;image-rendering:pixelated">
            <span style="width:16px;height:16px;border-radius:50%;background:#dadce0"></span>
          </div>
        </div>

        <!-- Dark surface -->
        <div style="background:#09090b;border:1px solid #27272a;border-radius:16px;padding:24px;display:flex;flex-direction:column;gap:20px">
          <div style="font-size:12px;font-weight:600;color:#a1a1aa;text-transform:uppercase;letter-spacing:0.06em">Dark Mode · Rendered PNG Icons &amp; Toolbar</div>
          <div style="display:flex;align-items:flex-end;gap:24px">
            ${[128, 48, 32, 16].map(s => `
              <div style="display:flex;flex-direction:column;align-items:center;gap:8px">
                <div style="border:1px dashed #3f3f46;background:#111115;display:grid;place-items:center">
                  <img src="${iconMap[s]}" width="${s}" height="${s}" style="display:block;image-rendering:${s <= 32 ? "pixelated" : "auto"}">
                </div>
                <span style="font-family:var(--mono);font-size:11px;color:#a1a1aa">${s}px</span>
              </div>`).join("")}
          </div>
          <!-- Simulated Chrome dark toolbar -->
          <div style="height:38px;border-radius:10px;background:#202124;border:1px solid #3c4043;padding:0 12px;display:flex;align-items:center;gap:10px">
            <div style="flex:1;height:24px;border-radius:999px;background:#171717;border:1px solid #3c4043;padding:0 12px;display:flex;align-items:center;font-size:11.5px;color:#9aa0a6;font-family:var(--mono)">https://git.northwind.example</div>
            <img src="${iconMap[16]}" width="16" height="16" style="display:block;image-rendering:pixelated">
            <span style="width:16px;height:16px;border-radius:50%;background:#3c4043"></span>
          </div>
        </div>
      </div>

      <!-- Wordmarks grid -->
      <div style="display:grid;grid-template-columns:1fr 1fr;gap:20px;flex:1">
        <div style="background:#ffffff;border:1px solid #e4e4e7;border-radius:16px;padding:24px;display:flex;align-items:center;justify-content:space-around">
          <img src="${wmHL}" height="64" style="display:block">
          <div style="width:1px;height:120px;background:#e4e4e7"></div>
          <img src="${wmSL}" height="136" style="display:block">
        </div>
        <div style="background:#09090b;border:1px solid #27272a;border-radius:16px;padding:24px;display:flex;align-items:center;justify-content:space-around">
          <img src="${wmHD}" height="64" style="display:block">
          <div style="width:1px;height:120px;background:#27272a"></div>
          <img src="${wmSD}" height="136" style="display:block">
        </div>
      </div>
    </div>`,
    "",
    "#f4f4f5"
  );
}

/** Icon HTML wrapper for exact transparent PNG rendering */
function iconHtml(size, tightMargin = false) {
  // Chrome Web Store 128x128 uses the canonical 96x96 artwork inside 128x128 (16px padding).
  // For tiny 16x16 / 32x32 toolbar icons, tightMargin trims half the outer padding so the mark stays crisp & bold.
  const svg = tightMargin
    ? ICON_SVG.replace('viewBox="0 0 128 128"', 'viewBox="8 8 112 112"')
    : ICON_SVG;
  return `<!doctype html><html><head><meta charset="utf-8"><style>
    html,body{margin:0;padding:0;width:${size}px;height:${size}px;background:transparent;overflow:hidden}
    svg{width:${size}px;height:${size}px;display:block}
  </style></head><body>${svg}</body></html>`;
}

mkdirSync(outDir, { recursive: true });

const browser = await chromium.launch({ channel: "chrome", headless: true });
try {
  async function render(filename, width, height, html, omitBackground = false) {
    const page = await browser.newPage({ viewport: { width, height }, deviceScaleFactor: 1 });
    await page.setContent(html, { waitUntil: "load" });
    await page.screenshot({ path: join(outDir, filename), type: "png", omitBackground });
    await page.close();
    console.log(`Rendered ${filename} (${width}x${height}${omitBackground ? ", transparent" : ""})`);
  }

  // 1. App Icons (transparent PNGs)
  await render("icon-128.png", 128, 128, iconHtml(128, false), true);
  await render("icon-48.png", 48, 48, iconHtml(48, true), true);
  await render("icon-32.png", 32, 32, iconHtml(32, true), true);
  await render("icon-16.png", 16, 16, iconHtml(16, true), true);

  // 2. Brand & toolbar legibility review sheet
  await render("brand-sheet.png", 1280, 760, brandSheetHtml(), false);

  // 3. Promo tiles
  await render("promo-small-440x280.png", 440, 280, promoSmallHtml(), false);
  await render("promo-marquee-1400x560.png", 1400, 560, promoMarqueeHtml(), false);

  // 4. Five Chrome Web Store screenshots (1280x800)
  await render("screenshot-01-vault.png", 1280, 800, shot01VaultHtml(), false);
  await render("screenshot-02-autofill.png", 1280, 800, shot02AutofillHtml(), false);
  await render("screenshot-03-popup.png", 1280, 800, shot03PopupHtml(), false);
  await render("screenshot-04-health.png", 1280, 800, shot04HealthHtml(), false);
  await render("screenshot-05-passkeys.png", 1280, 800, shot05PasskeysHtml(), false);
} finally {
  await browser.close();
}
