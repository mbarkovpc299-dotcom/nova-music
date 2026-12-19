// Nova Музыка — API: /api/nm?action=…
//   GET  health
//   POST register {email, password, name}
//   POST login    {email, password}
//   POST logout
//   GET  me
//   GET  state
//   PUT  state    {state}
//   POST import-url  {url}
//   POST import-text {text, title}
//   POST import-export {items:[{title, artist}], title, platform}
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  HttpError, send, readBody, kv, kvGetJson, kvSetJson,
  normEmail, validEmail, hashPassword, verifyPassword, uid, token, hashToken,
  sessionUser, requireUser, publicUser, loadState, saveState, defaultState,
  importFromUrl, importFromText, importFromExport, importFromSongs,
} from "../lib/core.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));

function catalogUrl(req) {
  const host = String(req.headers["x-forwarded-host"] || req.headers.host || "localhost").split(",")[0].trim();
  const proto = req.headers["x-forwarded-proto"] || "https";
  return proto + "://" + host + "/catalog.json";
}

function readCatalogFromDisk() {
  // catalog.json попадает в бандл функции через vercel.json → functions.includeFiles
  const candidates = [
    path.join(process.cwd(), "catalog.json"),
    path.join(HERE, "..", "catalog.json"),
    path.join(HERE, "catalog.json"),
    path.join(process.cwd(), "..", "catalog.json"),
  ];
  for (const p of candidates) {
    try {
      if (!fs.existsSync(p)) continue;
      const j = JSON.parse(fs.readFileSync(p, "utf8"));
      if (j && Array.isArray(j.tracks)) return j.tracks;
    } catch { /* пробуем следующий путь */ }
  }
  return null;
}

async function loadCatalogTracks(req) {
  const disk = readCatalogFromDisk();
  if (disk) return disk;
  try {
    const r = await fetch(catalogUrl(req), { headers: { "Cache-Control": "no-cache" } });
    if (r.ok) {
      const ct = r.headers.get("content-type") || "";
      const j = await r.json();
      if (j && Array.isArray(j.tracks)) return j.tracks;
    }
  } catch { /* ниже — понятная ошибка */ }
  throw new HttpError(502, "Не удалось прочитать каталог треков");
}

async function issueSession(user) {
  const t = token();
  await kv("SET", "sess:" + hashToken(t), user.id, "EX", 60 * 60 * 24 * 30);
  return t;
}

async function bumpRate(key, limit, windowSec) {
  const n = await kv("INCR", key);
  if (n === 1) await kv("EXPIRE", key, windowSec);
  if (n > limit) throw new HttpError(429, "Слишком много попыток. Повторите позже");
}

export default async function handler(req, res) {
  const url = new URL(req.url, "http://localhost");
  const action = url.searchParams.get("action") || "";
  try {
    if (req.method === "OPTIONS") {
      res.statusCode = 204;
      res.end();
      return;
    }

    if (action === "health") {
      let kvOk = false;
      try { kvOk = (await kv("PING")) === "PONG"; } catch { kvOk = false; }
      return send(res, 200, { ok: true, kv: kvOk, ts: Date.now() });
    }

    if (action === "register" && req.method === "POST") {
      const b = await readBody(req);
      const email = normEmail(b.email);
      const name = String(b.name || "").trim().slice(0, 60);
      const password = String(b.password || "");
      if (!validEmail(email)) throw new HttpError(400, "Укажите корректный e-mail");
      if (password.length < 6) throw new HttpError(400, "Пароль должен быть не короче 6 символов");
      const ip = (req.headers["x-forwarded-for"] || "").split(",")[0].trim();
      await bumpRate("rate:reg:" + ip, 10, 3600);
      if (await kv("GET", "email:" + email)) throw new HttpError(409, "Эта почта уже зарегистрирована — войдите");
      const id = uid("u");
      const pwd = hashPassword(password);
      const user = { id, email, name: name || email.split("@")[0], salt: pwd.salt, hash: pwd.hash, createdAt: Date.now() };
      await kvSetJson("user:" + id, user);
      await kv("SET", "email:" + email, id);
      await kvSetJson("state:" + id, defaultState());
      const t = await issueSession(user);
      return send(res, 200, { ok: true, token: t, user: publicUser(user), state: defaultState() });
    }

    if (action === "login" && req.method === "POST") {
      const b = await readBody(req);
      const email = normEmail(b.email);
      const password = String(b.password || "");
      const ip = (req.headers["x-forwarded-for"] || "").split(",")[0].trim();
      await bumpRate("rate:login:" + ip, 30, 600);
      const userId = await kv("GET", "email:" + email);
      if (!userId) throw new HttpError(401, "Неверный e-mail или пароль");
      const user = await kvGetJson("user:" + userId);
      if (!user || !verifyPassword(password, user.salt, user.hash)) throw new HttpError(401, "Неверный e-mail или пароль");
      const t = await issueSession(user);
      return send(res, 200, { ok: true, token: t, user: publicUser(user) });
    }

    if (action === "logout" && req.method === "POST") {
      const auth = req.headers.authorization || "";
      const m = /^Bearer\s+([a-f0-9]{64})$/i.exec(auth);
      if (m) await kv("DEL", "sess:" + hashToken(m[1]));
      return send(res, 200, { ok: true });
    }

    if (action === "me" && req.method === "GET") {
      const user = await sessionUser(req);
      return send(res, 200, { ok: true, user: publicUser(user) });
    }

    if (action === "state" && req.method === "GET") {
      const user = await requireUser(req);
      const state = await loadState(user.id);
      return send(res, 200, { ok: true, state, user: publicUser(user) });
    }

    if (action === "state" && (req.method === "PUT" || req.method === "POST")) {
      const user = await requireUser(req);
      const b = await readBody(req);
      const saved = await saveState(user.id, b && b.state);
      return send(res, 200, { ok: true, state: { updatedAt: saved.updatedAt } });
    }

    if (action === "import-url" && req.method === "POST") {
      const b = await readBody(req);
      const catalogTracks = await loadCatalogTracks(req);
      const result = await importFromUrl(String(b.url || ""), catalogTracks);
      return send(res, 200, { ok: true, ...result });
    }

    if (action === "import-text" && req.method === "POST") {
      const b = await readBody(req);
      const catalogTracks = await loadCatalogTracks(req);
      const result = importFromText(String(b.text || ""), catalogTracks, String(b.title || ""));
      return send(res, 200, { ok: true, platform: "text", sourceUrl: "", ...result });
    }

    if (action === "import-export" && req.method === "POST") {
      const b = await readBody(req);
      const catalogTracks = await loadCatalogTracks(req);
      const rows = Array.isArray(b.items) ? b.items.map(x => ({ title: x && x.title, artist: x && x.artist })) : [];
      const result = importFromSongs(rows, catalogTracks, String(b.title || "Импортированный плейлист"), String(b.platform || "file"));
      return send(res, 200, { ok: true, sourceUrl: "", ...result });
    }

    throw new HttpError(404, "Неизвестное действие: " + action);
  } catch (e) {
    if (e instanceof HttpError) return send(res, e.status, { ok: false, error: e.message });
    console.error("nm api error", e);
    return send(res, 500, { ok: false, error: "Внутренняя ошибка сервера" });
  }
}
