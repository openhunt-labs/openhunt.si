// Writes Cloudflare Pages `_headers` (strict CSP) and an offline service worker into ./out.
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join, relative, sep } from "node:path";

const OUT = new URL("../out/", import.meta.url).pathname;

// Keyless APIs that tools may call, only on explicit user action.
// rdap.org answers with a redirect to the authoritative registry, so the common registry RDAP hosts are listed too.
const CONNECT = [
  "'self'",
  "https://api.osv.dev",
  "https://dns.google",
  "https://hashlookup.circl.lu",
  "https://rdap.org",
  "https://rdap.verisign.com",
  "https://rdap.identitydigital.services",
  "https://rdap.publicinterestregistry.org",
  "https://pubapi.registry.google",
  "https://rdap.centralnic.com",
  "https://rdap.nominet.uk",
  "https://rdap.donuts.co",
  "https://rdap.nic.io",
  "https://rdap.registry.co",
  "https://rdap.afilias-srs.net",
];
if (process.env.NEXT_PUBLIC_WAITLIST_ENDPOINT) {
  try {
    CONNECT.push(new URL(process.env.NEXT_PUBLIC_WAITLIST_ENDPOINT).origin);
  } catch {
    console.warn("postbuild: NEXT_PUBLIC_WAITLIST_ENDPOINT is not a valid URL; skipped in CSP");
  }
}

const CSP = [
  "default-src 'self'",
  // Next.js static export inlines bootstrapping scripts; the theme init script is inline too.
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  `connect-src ${CONNECT.join(" ")}`,
  "worker-src 'self' blob:",
  "manifest-src 'self'",
  "frame-src 'none'",
  "frame-ancestors 'none'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self' mailto:",
  "upgrade-insecure-requests",
].join("; ");

const headers = `/*
  Content-Security-Policy: ${CSP}
  X-Content-Type-Options: nosniff
  Referrer-Policy: no-referrer
  Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=(), interest-cohort=()
  Cross-Origin-Opener-Policy: same-origin
  Strict-Transport-Security: max-age=63072000; includeSubDomains; preload
  X-Frame-Options: DENY

/_next/static/*
  Cache-Control: public, max-age=31536000, immutable

/sw.js
  Cache-Control: no-cache
`;
writeFileSync(join(OUT, "_headers"), headers);

function walk(dir) {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

const files = walk(OUT)
  .map((p) => "/" + relative(OUT, p).split(sep).join("/"))
  .filter((p) => !/^\/(_headers|_redirects|sw\.js)$/.test(p) && !p.endsWith(".txt") && !p.endsWith(".map"))
  .map((p) => p.replace(/index\.html$/, ""));

const hash = createHash("sha256");
for (const f of files.sort()) hash.update(f);
hash.update(readFileSync(join(OUT, "index.html")));
const version = hash.digest("hex").slice(0, 12);

const sw = `/* OpenHunt offline service worker, generated at build time. Caches only the app itself, never user data. */
const CACHE = "openhunt-${version}";
const PRECACHE = ${JSON.stringify(files)};

self.addEventListener("install", (e) => {
  e.waitUntil(
    caches.open(CACHE).then(async (c) => {
      for (let i = 0; i < PRECACHE.length; i += 20) {
        await c.addAll(PRECACHE.slice(i, i + 20)).catch(() => {});
      }
    }).then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k.startsWith("openhunt-") && k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim()),
  );
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (req.mode === "navigate") {
    e.respondWith(
      fetch(req.url, { cache: "no-cache", credentials: "same-origin" })
        .then((res) => {
          const copy = res.clone();
          caches.open(CACHE).then((c) => c.put(req, copy));
          return res;
        })
        .catch(async () => (await caches.match(req, { ignoreSearch: true })) || (await caches.match(url.pathname.replace(/\\/?$/, "/"))) || (await caches.match("/404.html")) || Response.error()),
    );
    return;
  }
  // Turbopack passes worker bootstrap config in the URL fragment. A cached Response carries its own URL
  // (without the fragment) which would become the worker's location, so hand workers a URL-less copy.
  const isWorker = req.destination === "worker" || req.destination === "sharedworker";
  e.respondWith(
    caches.match(req).then(
      (hit) =>
        (hit && isWorker ? new Response(hit.body, { status: hit.status, statusText: hit.statusText, headers: hit.headers }) : hit) ||
        fetch(req).then((res) => {
          if (res.ok) {
            const copy = res.clone();
            caches.open(CACHE).then((c) => c.put(req, copy));
          }
          return isWorker ? new Response(res.body, { status: res.status, statusText: res.statusText, headers: res.headers }) : res;
        }),
    ),
  );
});
`;
writeFileSync(join(OUT, "sw.js"), sw);
console.log(`postbuild: wrote _headers and sw.js (${files.length} precached files, cache ${version})`);
