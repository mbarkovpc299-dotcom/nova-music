// Nova Музыка — общая серверная логика: KV-хранилище, аккаунты, импорт плейлистов.
import crypto from "node:crypto";

const KV_URL = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || "";
const KV_TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || "";

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

// ───────────────────────── Redis (Upstash REST) ─────────────────────────

export async function kv(...args) {
  if (!KV_URL || !KV_TOKEN) throw new HttpError(503, "Хранилище не настроено (KV_REST_API_URL)");
  const r = await fetch(KV_URL, {
    method: "POST",
    headers: { Authorization: "Bearer " + KV_TOKEN, "Content-Type": "application/json" },
    body: JSON.stringify(args),
  });
  if (!r.ok) throw new HttpError(502, "Ошибка хранилища: HTTP " + r.status);
  const data = await r.json();
  if (data.error) throw new HttpError(502, "Ошибка хранилища: " + data.error);
  return data.result;
}

export async function kvGetJson(key) {
  const raw = await kv("GET", key);
  if (!raw) return null;
  try { return JSON.parse(raw); } catch { return null; }
}

export async function kvSetJson(key, value) {
  return kv("SET", key, JSON.stringify(value));
}

// ───────────────────────── HTTP helpers ─────────────────────────

export function send(res, status, obj, extraHeaders = {}) {
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Cache-Control", "no-store");
  for (const [k, v] of Object.entries(extraHeaders)) res.setHeader(k, v);
  res.end(JSON.stringify(obj));
}

export async function readBody(req) {
  if (req.body !== undefined && req.body !== null) {
    if (typeof req.body === "object") return req.body;
    try { return JSON.parse(req.body); } catch { return {}; }
  }
  const chunks = [];
  let size = 0;
  for await (const ch of req) {
    size += ch.length;
    if (size > 300000) throw new HttpError(413, "Слишком большой запрос");
    chunks.push(ch);
  }
  if (!chunks.length) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8")); } catch { return {}; }
}

// ───────────────────────── аккаунты ─────────────────────────

const EMAIL_RE = /^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}$/;
const PBKDF2_ITER = 120000;

export function normEmail(s) { return String(s || "").trim().toLowerCase(); }
export function validEmail(s) { return EMAIL_RE.test(normEmail(s)) && normEmail(s).length <= 200; }

export function hashPassword(password, salt) {
  const s = salt || crypto.randomBytes(16).toString("hex");
  const h = crypto.pbkdf2Sync(String(password), s, PBKDF2_ITER, 32, "sha256").toString("hex");
  return { salt: s, hash: h };
}

export function verifyPassword(password, salt, hash) {
  const h = crypto.pbkdf2Sync(String(password), salt, PBKDF2_ITER, 32, "sha256").toString("hex");
  const a = Buffer.from(h, "hex"), b = Buffer.from(String(hash || ""), "hex");
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}

export function uid(prefix) { return prefix + crypto.randomBytes(8).toString("hex"); }
export function token() { return crypto.randomBytes(32).toString("hex"); }
export function hashToken(t) { return crypto.createHash("sha256").update(String(t)).digest("hex"); }

export async function sessionUser(req) {
  const auth = req.headers.authorization || "";
  const m = /^Bearer\s+([a-f0-9]{64})$/i.exec(auth);
  if (!m) return null;
  const userId = await kv("GET", "sess:" + hashToken(m[1]));
  if (!userId) return null;
  return await kvGetJson("user:" + userId);
}

export async function requireUser(req) {
  const u = await sessionUser(req);
  if (!u) throw new HttpError(401, "Нужно войти в аккаунт");
  return u;
}

export function publicUser(u) {
  return u ? { id: u.id, email: u.email, name: u.name, createdAt: u.createdAt } : null;
}

export function defaultState() {
  return { likes: [], history: [], playlists: [], imports: [], updatedAt: Date.now() };
}

export function normalizeList(arr, max = 500) {
  if (!Array.isArray(arr)) return [];
  const seen = new Set();
  const out = [];
  for (const x of arr) {
    const s = String(x || "").slice(0, 80);
    if (s && !seen.has(s)) { seen.add(s); out.push(s); }
    if (out.length >= max) break;
  }
  return out;
}

export function normalizeState(s) {
  const d = defaultState();
  if (!s || typeof s !== "object") return d;
  const playlists = [];
  const plIds = new Set();
  for (const p of Array.isArray(s.playlists) ? s.playlists : []) {
    if (!p || typeof p !== "object") continue;
    const id = String(p.id || "").slice(0, 60);
    if (!id || plIds.has(id)) continue;
    plIds.add(id);
    const items = [];
    for (const it of Array.isArray(p.items) ? p.items : []) {
      if (!it || typeof it !== "object") continue;
      const title = String(it.title || "").slice(0, 200).trim();
      if (!title) continue;
      items.push({
        id: String(it.id || "").slice(0, 60) || uid("i"),
        title,
        artist: String(it.artist || "").slice(0, 200).trim(),
        matched: !!it.matched,
        trackId: it.matched ? String(it.trackId || "").slice(0, 60) : "",
      });
      if (items.length >= 1000) break;
    }
    playlists.push({
      id,
      title: String(p.title || "Плейлист").slice(0, 120),
      origin: String(p.origin || "Nova").slice(0, 60),
      sourceUrl: String(p.sourceUrl || "").slice(0, 500),
      cover: String(p.cover || "").slice(0, 500),
      items,
      createdAt: Number(p.createdAt) || Date.now(),
    });
    if (playlists.length >= 100) break;
  }
  return {
    likes: normalizeList(s.likes, 500),
    history: normalizeList(s.history, 300),
    playlists,
    imports: Array.isArray(s.imports) ? s.imports.slice(0, 30) : [],
    updatedAt: Date.now(),
  };
}

export async function loadState(userId) {
  const s = await kvGetJson("state:" + userId);
  return s ? normalizeState(s) : defaultState();
}

export async function saveState(userId, state) {
  const s = normalizeState(state);
  await kvSetJson("state:" + userId, s);
  return s;
}

// ───────────────────────── матчинг с каталогом ─────────────────────────

export function normText(s) {
  return String(s || "")
    .toLowerCase()
    .replace(/ё/g, "е")
    .replace(/[^\p{L}\p{N}]+/gu, " ")
    .trim();
}

function _score(tt, ta, nt, na) {
  let s = 0;
  if (!tt || !nt) return 0;
  if (tt === nt) s += 0.65;
  else if ((tt.startsWith(nt) || nt.startsWith(tt)) && Math.min(tt.length, nt.length) >= 6) s += 0.45;
  else return 0;
  if (na) {
    if (ta === na) s += 0.35;
    else if (ta.includes(na) || na.includes(ta)) s += 0.2;
    else s -= 0.25;
  }
  return s;
}

export function matchCatalog(tracks, title, artist) {
  const nt = normText(title), na = normText(artist);
  if (!nt) return null;
  let best = null, bestScore = 0;
  for (const t of tracks) {
    const tt = normText(t.title), ta = normText(t.artist);
    // прямое прочтение «Исполнитель — Название» и обратное «Название — Исполнитель»
    let s = Math.max(_score(tt, ta, nt, na), na ? _score(tt, ta, na, nt) : 0);
    if (s > bestScore) { bestScore = s; best = t; }
  }
  return bestScore >= 0.6 ? (best ? best.id : null) : null;
}

export function parseTrackLine(raw) {
  let s = String(raw || "").replace(/\uFEFF/g, "").trim();
  if (!s) return null;
  if (/^#/.test(s)) return null;
  // строка M3U с названием
  const ext = /^#EXTINF:\s*[^,]*,(.+)$/i.exec(s);
  if (ext) s = ext[1].trim();
  if (/^#/.test(s)) return null;
  // URL-строки пропускаем
  if (/^(https?:\/\/|magnet:)/i.test(s)) return null;
  // нумерация списка: «1. », «12) », «3 — »
  s = s.replace(/^\s*\d{1,4}[.)]\s+/, "").trim();
  if (!s) return null;
  // «Исполнитель — Название»
  let m = /^(.+?)\s+[—–-]\s+(.+)$/.exec(s);
  let title, artist;
  if (!m) {
    title = s; artist = "";
  } else {
    // стандартный порядок «Исполнитель — Название»; обратный порядок ловит matchCatalog
    artist = m[1].trim();
    title = m[2].trim();
  }
  // убрать «- Remastered 2011», «(Official Video)» и т.п. только для матчинга — оставляем как есть
  title = title.replace(/\s*\(\d{4}\s*remaster[^)]*\)/i, "").trim();
  if (!title || title.length > 200) return null;
  return { title: title.slice(0, 200), artist: artist.slice(0, 200) };
}

export function parseTrackText(text) {
  const out = [];
  const seen = new Set();
  for (const line of String(text || "").split(/\r?\n/)) {
    let p = null;
    if (/^#EXTINF:/i.test(line.trim())) continue; // берём из строки #EXTINF ниже
    if (/^#EXTM3U/i.test(line.trim())) continue;
    // формат «#EXTINF:...ВИСПОЛНИТЕЛЬ - НАЗВАНИЕ» / «ВИСПОЛНИТЕЛЬ — НАЗВАНИЕ»
    let m = /^#EXTINF:\s*\d+(?:\.\d+)?\s*(?:\/[^,]*)?\s*,(.+)$/i.exec(line.trim());
    if (m) p = parseTrackLine(m[1]);
    else if (!/^#/.test(line.trim())) p = parseTrackLine(line);
    if (!p) continue;
    const key = (p.artist + "|" + p.title).toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(p);
    if (out.length >= 500) break;
  }
  return out;
}

// ───────────────────────── импорт по ссылкам ─────────────────────────

const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126 Safari/537.36";

async function fetchText(url, timeoutMs = 12000) {
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(url, { headers: { "User-Agent": UA, "Accept-Language": "ru-RU,ru;q=0.9,en;q=0.8" }, signal: ctrl.signal, redirect: "follow" });
    return { status: r.status, text: r.ok ? await r.text() : "" };
  } catch (e) {
    throw new HttpError(502, "Не удалось открыть ссылку: " + (e && e.name === "AbortError" ? "таймаут" : String(e && e.message || e)));
  } finally {
    clearTimeout(t);
  }
}

export function detectPlatform(url) {
  const h = (() => { try { return new URL(url).hostname.toLowerCase(); } catch { return ""; } })();
  if (h.endsWith("music.apple.com")) return "apple";
  if (h.endsWith("deezer.com")) return "deezer";
  if (h.endsWith("spotify.com")) return "spotify";
  if (h.endsWith("youtube.com") || h.endsWith("youtu.be") || h.endsWith("music.youtube.com")) return "youtube";
  if (h.endsWith("vk.com") || h.endsWith("vk.ru")) return "vk";
  if (h.endsWith("music.yandex.ru") || h.endsWith("music.yandex.com") || h.endsWith("music.yandex.by") || h.endsWith("music.yandex.kz")) return "yandex";
  return "link";
}

function safeUrl(raw) {
  let u;
  try { u = new URL(String(raw).trim()); } catch { throw new HttpError(400, "Некорректная ссылка"); }
  if (u.protocol !== "https:" && u.protocol !== "http:") throw new HttpError(400, "Поддерживаются только http/https-ссылки");
  return u.href;
}

async function importApple(url) {
  const { status, text } = await fetchText(url);
  if (status !== 200) throw new HttpError(502, "Apple Music вернул HTTP " + status);
  let name = "";
  const songs = [];
  const ld = /<script[^>]*type="application\/ld\+json"[^>]*>([\s\S]*?)<\/script>/i.exec(text);
  if (ld) {
    try {
      const d = JSON.parse(ld[1]);
      name = String(d.name || "");
      const list = Array.isArray(d.track) ? d.track : (d.track ? [d.track] : []);
      for (const tr of list) {
        let title = String(tr.name || "").trim();
        let artist = "";
        const by = tr.byArtist;
        if (by) artist = Array.isArray(by) ? String(by[0] && by[0].name || "") : String(by.name || "");
        if (title) songs.push({ title: title.slice(0, 200), artist: artist.slice(0, 200) });
      }
    } catch { /* ignore */ }
  }
  // исполнители из serialized-server-data (в JSON-LD их нет)
  const sd = /<script[^>]*id="serialized-server-data"[^>]*>([\s\S]*?)<\/script>/i.exec(text);
  if (sd) {
    try {
      const d = JSON.parse(sd[1]);
      const pairs = [];
      const walk = (o) => {
        if (!o || typeof o !== "object") return;
        if (Array.isArray(o)) { o.forEach(walk); return; }
        if (typeof o.artistName === "string" && typeof o.title === "string") pairs.push({ title: o.title, artist: o.artistName });
        for (const v of Object.values(o)) walk(v);
      };
      walk(d);
      for (const s of songs) {
        if (s.artist) continue;
        const hit = pairs.find(p => p.title.trim().toLowerCase() === s.title.toLowerCase());
        if (hit) s.artist = String(hit.artist).slice(0, 200);
      }
    } catch { /* ignore */ }
  }
  if (!songs.length) throw new HttpError(422, "Не удалось найти треки в плейлисте Apple Music (возможно, плейлист закрыт или страница изменилась)");
  return { platform: "apple", title: name || "Импорт Apple Music", sourceUrl: url, songs };
}

async function importDeezer(url) {
  const m = /deezer\.com\/(?:[a-z]{2}\/)?playlist\/(\d+)/i.exec(url);
  if (!m) throw new HttpError(400, "Не похоже на ссылку плейлиста Deezer");
  const id = m[1];
  const { status, text } = await fetchText("https://api.deezer.com/playlist/" + id);
  if (status !== 200) throw new HttpError(502, "Deezer вернул HTTP " + status);
  let d;
  try { d = JSON.parse(text); } catch { throw new HttpError(502, "Deezer вернул не JSON"); }
  if (d.error) throw new HttpError(422, "Deezer: " + (d.error.message || "ошибка"));
  const songs = [];
  let data = Array.isArray(d.tracks && d.tracks.data) ? d.tracks.data : [];
  let next = d.tracks && d.tracks.next;
  let guard = 0;
  while (data.length && songs.length < 500 && guard++ < 10) {
    for (const t of data) {
      if (!t || !t.title) continue;
      songs.push({ title: String(t.title).slice(0, 200), artist: String(t.artist && t.artist.name || "").slice(0, 200) });
      if (songs.length >= 500) break;
    }
    if (!next) break;
    const r = await fetchText(next);
    if (r.status !== 200) break;
    let j; try { j = JSON.parse(r.text); } catch { break; }
    data = Array.isArray(j.data) ? j.data : [];
    next = j.next;
  }
  if (!songs.length) throw new HttpError(422, "В плейлисте Deezer не нашлось треков");
  return { platform: "deezer", title: String(d.title || "Импорт Deezer"), sourceUrl: url, songs };
}

async function importByPage(url) {
  const platform = detectPlatform(url);
  const { status, text } = await fetchText(url);
  const labels = { spotify: "Spotify", youtube: "YouTube", yandex: "Яндекс Музыка", vk: "VK", link: "страница" };
  if (platform === "yandex") {
    throw new HttpError(422, "Для Яндекс Музыки: откройте плейлист → «Поделиться» → скопируйте ссылку — или воспользуйтесь экспортом в CSV/TXT (Яндекс Музыка → плейлист → «Скачать» / экспорт). Автоматическое чтение страниц Яндекс Музыки недоступно.");
  }
  if (platform === "spotify") {
    throw new HttpError(422, "Страница Spotify не отдаёт список треков без входа. Используйте экспорт плейлиста в CSV (например, через сервис экспорта) или вставьте список «Исполнитель — Название» текстом/файлом.");
  }
  if (platform === "vk") {
    throw new HttpError(422, "Ссылки VK требуют авторизации. Скопируйте список треков или экспортируйте плейлист в CSV/TXT и загрузите файл.");
  }
  if (platform === "youtube") {
    throw new HttpError(422, "YouTube отдаёт данные только с защитой от ботов. Используйте экспорт плейлиста в CSV/TXT или вставьте список текстом.");
  }
  if (platform === "link") {
    return { platform: "link", title: "Импорт по ссылке", sourceUrl: url, songs: parseLinksInPage(text).map(s => ({ title: s.name, artist: s.artist })) };
  }
  throw new HttpError(422, "Ссылка " + labels[platform] + " не поддерживается — вставьте список треков текстом или файлом");
}

function parseLinksInPage(html) {
  // общий случай: страница со списком «Артист — Название» в тексте
  const out = [];
  const text = String(html || "").replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<style[\s\S]*?<\/style>/gi, " ").replace(/<[^>]+>/g, "\n");
  for (const s of parseTrackText(text)) out.push({ name: s.title, artist: s.artist });
  return out.slice(0, 500);
}

export async function importFromUrl(rawUrl, catalogTracks) {
  const url = safeUrl(rawUrl);
  const platform = detectPlatform(url);
  let res;
  if (platform === "apple") res = await importApple(url);
  else if (platform === "deezer") res = await importDeezer(url);
  else res = await importByPage(url);
  const items = (res.songs || []).slice(0, 500).map((s, i) => {
    const title = String(s.title || "").trim();
    const artist = String(s.artist || "").trim();
    const trackId = matchCatalog(catalogTracks, title, artist);
    return { id: uid("i"), title: title.slice(0, 200), artist: artist.slice(0, 200), matched: !!trackId, trackId: trackId || "" };
  }).filter(x => x.title);
  if (!items.length) throw new HttpError(422, "В плейлисте не найдено ни одного трека");
  return { platform: res.platform || platform, title: String(res.title || "Импорт").slice(0, 120), sourceUrl: url, items };
}

export function importFromSongs(songs, catalogTracks, title, platform) {
  const items = [];
  const seen = new Set();
  for (const s of Array.isArray(songs) ? songs : []) {
    const title2 = String(s && s.title || "").trim();
    const artist = String(s && s.artist || "").trim();
    if (!title2) continue;
    const key = (artist + "|" + title2).toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    const trackId = matchCatalog(catalogTracks, title2, artist);
    items.push({ id: uid("i"), title: title2.slice(0, 200), artist: artist.slice(0, 200), matched: !!trackId, trackId: trackId || "" });
    if (items.length >= 500) break;
  }
  if (!items.length) throw new HttpError(422, "Не найдено ни одного трека для импорта");
  return { platform: platform || "manual", title: String(title || "Импортированный плейлист").slice(0, 120), sourceUrl: "", items };
}

export function importFromText(text, catalogTracks, title) {
  const parsed = parseTrackText(text);
  if (!parsed.length) throw new HttpError(422, "Не удалось распознать треки. Вставьте список: по одному треку в строке, в формате «Исполнитель — Название».");
  return importFromSongs(parsed, catalogTracks, title || "Импортированный плейлист", "text");
}

export function importFromExport(rows, catalogTracks, title, platform) {
  return importFromSongs(rows, catalogTracks, title || "Импортированный плейлист", platform || "file");
}
