// nav-api: Cloudflare Worker + D1 backend for han navigation page
// Security: admin password stored as SHA-256 hash in D1 settings table,
// session tokens stored hashed, login rate-limited, strict input validation.

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization",
  "Access-Control-Max-Age": "86400",
};

function json(data, status = 200, extra = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS, ...extra },
  });
}

async function sha256(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

function randomToken() {
  const a = new Uint8Array(32);
  crypto.getRandomValues(a);
  return [...a].map((b) => b.toString(16).padStart(2, "0")).join("");
}

async function ensureSchema(db) {
  await db.batch([
    db.prepare(`CREATE TABLE IF NOT EXISTS links(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL, url TEXT NOT NULL, grp TEXT NOT NULL DEFAULT '常用站点',
      descr TEXT NOT NULL DEFAULT '', icon TEXT NOT NULL DEFAULT '',
      sort INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL DEFAULT 0, clicks INTEGER NOT NULL DEFAULT 0)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY, expires INTEGER NOT NULL)`),
    db.prepare(`CREATE TABLE IF NOT EXISTS login_fails(ip_hash TEXT PRIMARY KEY, n INTEGER NOT NULL, until INTEGER NOT NULL)`),
  ]);
  await db.prepare('ALTER TABLE links ADD COLUMN clicks INTEGER NOT NULL DEFAULT 0').run().catch(()=>{});
  const row = await db.prepare("SELECT v FROM settings WHERE k='admin_hash'").first();
  if (!row) {
    // initial password hash injected at deploy time via env INIT_ADMIN_HASH
    return false;
  }
  return true;
}

async function auth(db, req) {
  const h = req.headers.get("Authorization") || "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  if (!token) return false;
  const th = await sha256(token);
  const row = await db.prepare("SELECT expires FROM sessions WHERE token_hash=?").bind(th).first();
  return !!row && row.expires > Date.now();
}

function validLink(b) {
  if (!b || typeof b !== "object") return "bad body";
  const name = String(b.name || "").trim();
  const url = String(b.url || "").trim();
  const grp = String(b.grp || "常用站点").trim();
  const descr = String(b.descr || "").trim();
  const icon = String(b.icon || "").trim();
  if (!name || name.length > 60) return "名称必填且不超过60字";
  if (url.length > 500 || !/^https?:\/\/[^\s<>"']+$/.test(url)) return "链接必须是 http/https 地址";
  if (grp.length > 30) return "分组名太长";
  if (descr.length > 500) return "简介不超过500字";
  if (icon.length > 60000) return "图标太大了";
  if (icon.startsWith("data:") && !/^data:image\/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/=]+$/.test(icon)) return "图标图片格式不合法";
  if (icon && /^https?:\/\//.test(icon) && /[\s<>"']/.test(icon)) return "图标地址不合法";
  if (icon && !/^https?:\/\//.test(icon) && !icon.startsWith("data:") && icon.length > 8) return "图标填图片地址或不超过8个字符";
  return { name, url, grp, descr, icon, sort: Number.isFinite(+b.sort) ? +b.sort : 0 };
}

const SEED = [
  ["Render", "https://dashboard.render.com", "我的服务", "免费主机控制台", "R"],
  ["SimpleShellMobile", "https://github.com/AngelCloudflare/SimpleShellMobile", "我的服务", "GitHub 仓库", "G"],
  ["LINUX DO", "https://linux.do", "我的服务", "社区 · LDC 积分", "L"],
  ["LDC 积分站", "https://credit.linux.do", "我的服务", "查余额和收入", "¥"],
  ["Muse · 可可", "https://muse.ai", "我的服务", "和可可聊天", "可"],
  ["Gmail", "https://mail.google.com", "我的服务", "邮箱", "✉"],
  ["AI Studio", "https://aistudio.google.com", "AI 工具", "Gemini API Key", "✦"],
  ["Fish Audio", "https://fish.audio", "AI 工具", "语音合成", "♪"],
  ["DeepSeek", "https://chat.deepseek.com", "AI 工具", "深度求索", "D"],
  ["豆包", "https://www.doubao.com", "AI 工具", "字节 AI", "豆"],
  ["哔哩哔哩", "https://www.bilibili.com", "常用站点", "看视频", "B"],
  ["YouTube", "https://www.youtube.com", "常用站点", "视频", "▶"],
  ["抖音", "https://www.douyin.com", "常用站点", "短视频", "抖"],
  ["IPPure", "https://ippure.com", "常用站点", "IP 纯净度检测", "IP"],
];

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const db = env.DB;
    if (req.method === "OPTIONS") return new Response(null, { headers: CORS });
    if (url.pathname === "/") return json({ ok: true, service: "nav-api" });

    const hasAdmin = await ensureSchema(db);
    if (!hasAdmin && env.INIT_ADMIN_HASH) {
      await db.prepare("INSERT OR REPLACE INTO settings(k,v) VALUES('admin_hash',?)")
        .bind(env.INIT_ADMIN_HASH).run();
      const cnt = await db.prepare("SELECT COUNT(*) c FROM links").first();
      if (!cnt.c) {
        const stmt = db.prepare("INSERT INTO links(name,url,grp,descr,icon,sort) VALUES(?,?,?,?,?,?)");
        await db.batch(SEED.map((s, i) => stmt.bind(s[0], s[1], s[2], s[3], s[4], i)));
      }
    }


    if (url.pathname === "/api/status" && req.method === "GET") {
      const t0 = Date.now();
      let render = { ok: false, ms: null, code: null };
      try {
        const r = await fetch("https://keepalive-swyr.onrender.com/", { method: "GET" });
        render = { ok: r.ok, ms: Date.now() - t0, code: r.status };
      } catch (e) { render.ms = Date.now() - t0; }
      const cnt = await db.prepare("SELECT COUNT(*) c FROM links").first().catch(() => ({ c: -1 }));
      return json({
        ok: true, time: new Date().toISOString(),
        colo: (req.cf && req.cf.colo) || "?", country: (req.cf && req.cf.country) || "?",
        db: { ok: cnt.c >= 0, links: cnt.c },
        render,
      }, 200, { "Cache-Control": "no-store" });
    }


    if (url.pathname === "/api/settings" && req.method === "GET") {
      const { results } = await db.prepare("SELECT k,v FROM settings WHERE k IN ('footer','title','subtitle','search_ph','filter_ph')").all();
      const out = { footer: "", title: "han 的导航", subtitle: "", search_ph: "搜索点什么…", filter_ph: "筛选链接…" };
      for (const r of results) out[r.k] = r.v;
      return json(out, 200, { "Cache-Control": "public, max-age=60" });
    }

    if (url.pathname === "/api/links" && req.method === "GET") {
      const { results } = await db.prepare(
        "SELECT id,name,url,grp,descr,icon,sort,clicks FROM links ORDER BY sort,id").all();
      return json({ links: results }, 200, { "Cache-Control": "public, max-age=60" });
    }

    if (url.pathname === "/api/login" && req.method === "POST") {
      const ip = req.headers.get("CF-Connecting-IP") || "unknown";
      const ipHash = await sha256(ip);
      const fail = await db.prepare("SELECT n,until FROM login_fails WHERE ip_hash=?").bind(ipHash).first();
      if (fail && fail.until > Date.now()) return json({ error: "尝试太频繁，稍后再试" }, 429);
      const body = await req.json().catch(() => ({}));
      const pw = String(body.password || "");
      await db.prepare('ALTER TABLE links ADD COLUMN clicks INTEGER NOT NULL DEFAULT 0').run().catch(()=>{});
  const row = await db.prepare("SELECT v FROM settings WHERE k='admin_hash'").first();
      const ok = row && pw && (await sha256("nav-admin:" + pw)) === row.v;
      if (!ok) {
        const n = (fail ? fail.n : 0) + 1;
        const until = n >= 5 ? Date.now() + 15 * 60 * 1000 : 0;
        await db.prepare("INSERT OR REPLACE INTO login_fails(ip_hash,n,until) VALUES(?,?,?)")
          .bind(ipHash, n >= 5 ? 0 : n, until).run();
        return json({ error: "密码不对" }, 401);
      }
      await db.prepare("DELETE FROM login_fails WHERE ip_hash=?").bind(ipHash).run();
      const token = randomToken();
      await db.prepare("INSERT INTO sessions(token_hash,expires) VALUES(?,?)")
        .bind(await sha256(token), Date.now() + 7 * 24 * 3600 * 1000).run();
      return json({ token });
    }


    // vault: server only stores ciphertext + salt + verifier hash; master password never leaves client
    if (url.pathname === "/api/vault" && req.method === "GET") {
      const { results } = await db.prepare("SELECT k,v FROM settings WHERE k IN ('vault_salt','vault_data')").all();
      const out = { salt: null, data: null };
      for (const r of results) { if (r.k === "vault_salt") out.salt = r.v; if (r.k === "vault_data") out.data = r.v; }
      return json(out, 200, { "Cache-Control": "no-store" });
    }
    if (url.pathname === "/api/vault" && req.method === "PUT") {
      const body = await req.json().catch(() => ({}));
      const salt = String(body.salt || ""), data = String(body.data || ""), authTok = String(body.auth || "");
      if (!/^[A-Za-z0-9+/=]{16,64}$/.test(salt) || data.length < 20 || data.length > 500000 || !/^[a-f0-9]{64}$/.test(authTok))
        return json({ error: "bad vault payload" }, 400);
      const row = await db.prepare("SELECT v FROM settings WHERE k='vault_verifier'").first();
      const vh = await sha256("vault-auth:" + authTok);
      if (row && row.v !== vh) return json({ error: "主密码不对" }, 401);
      await db.batch([
        db.prepare("INSERT OR REPLACE INTO settings(k,v) VALUES('vault_salt',?)").bind(salt),
        db.prepare("INSERT OR REPLACE INTO settings(k,v) VALUES('vault_data',?)").bind(data),
        db.prepare("INSERT OR REPLACE INTO settings(k,v) VALUES('vault_verifier',?)").bind(vh),
      ]);
      return json({ ok: true });
    }

    const cm = url.pathname.match(/^\/api\/links\/(\d+)\/click$/);
    if (cm && req.method === "POST") {
      await db.prepare("UPDATE links SET clicks=clicks+1 WHERE id=?").bind(+cm[1]).run();
      return json({ ok: true });
    }

    const fm = url.pathname.match(/^\/api\/files\/(.+)$/);
    if (fm && req.method === "GET" && env.FILES) {
      const name = decodeURIComponent(fm[1]);
      const r = await env.FILES.getWithMetadata("f:" + name, { type: "arrayBuffer" });
      if (!r.value) return json({ error: "文件不存在" }, 404);
      return new Response(r.value, { headers: { ...CORS, "Content-Type": (r.metadata && r.metadata.type) || "application/octet-stream", "Content-Disposition": "attachment; filename*=UTF-8''" + encodeURIComponent(name) } });
    }

    // everything below needs admin session
    if (!(await auth(db, req))) return json({ error: "未登录" }, 401);

    if (url.pathname === "/api/links" && req.method === "POST") {
      const v = validLink(await req.json().catch(() => null));
      if (typeof v === "string") return json({ error: v }, 400);
      const r = await db.prepare(
        "INSERT INTO links(name,url,grp,descr,icon,sort,created_at) VALUES(?,?,?,?,?,?,?)")
        .bind(v.name, v.url, v.grp, v.descr, v.icon, v.sort, Date.now()).run();
      return json({ id: r.meta.last_row_id });
    }

    const m = url.pathname.match(/^\/api\/links\/(\d+)$/);
    if (m && req.method === "PUT") {
      const v = validLink(await req.json().catch(() => null));
      if (typeof v === "string") return json({ error: v }, 400);
      await db.prepare("UPDATE links SET name=?,url=?,grp=?,descr=?,icon=?,sort=? WHERE id=?")
        .bind(v.name, v.url, v.grp, v.descr, v.icon, v.sort, +m[1]).run();
      return json({ ok: true });
    }
    if (m && req.method === "DELETE") {
      await db.prepare("DELETE FROM links WHERE id=?").bind(+m[1]).run();
      return json({ ok: true });
    }


    if (url.pathname === "/api/files" && req.method === "GET") {
      if (!env.FILES) return json({ error: "FILES KV 未绑定" }, 500);
      const list = await env.FILES.list({ prefix: "f:" });
      return json({ files: list.keys.map(k => ({ name: k.name.slice(2), size: k.metadata && k.metadata.size, type: k.metadata && k.metadata.type, at: k.metadata && k.metadata.at })) });
    }
    if (url.pathname === "/api/files" && req.method === "POST") {
      if (!env.FILES) return json({ error: "FILES KV 未绑定" }, 500);
      const name = String(url.searchParams.get("name") || "").slice(0, 120).replace(/[/\\]/g, "_");
      if (!name) return json({ error: "缺文件名" }, 400);
      const buf = await req.arrayBuffer();
      if (!buf.byteLength || buf.byteLength > 25 * 1024 * 1024) return json({ error: "文件需在25MB内" }, 400);
      await env.FILES.put("f:" + name, buf, { metadata: { size: buf.byteLength, type: req.headers.get("Content-Type") || "application/octet-stream", at: Date.now() } });
      return json({ ok: true, name, size: buf.byteLength });
    }
    if (fm && req.method === "DELETE") {
      await env.FILES.delete("f:" + decodeURIComponent(fm[1]));
      return json({ ok: true });
    }
    if (fm && req.method === "PUT") {
      const body = await req.json().catch(() => ({}));
      const nn = String(body.name || "").slice(0, 120).replace(/[/\\]/g, "_");
      if (!nn) return json({ error: "缺新名" }, 400);
      const r = await env.FILES.getWithMetadata("f:" + decodeURIComponent(fm[1]), { type: "arrayBuffer" });
      if (!r.value) return json({ error: "文件不存在" }, 404);
      await env.FILES.put("f:" + nn, r.value, { metadata: r.metadata });
      await env.FILES.delete("f:" + decodeURIComponent(fm[1]));
      return json({ ok: true, name: nn });
    }

    if (url.pathname === "/api/export" && req.method === "GET") {
      const { results } = await db.prepare("SELECT name,url,grp,descr,icon,sort,clicks FROM links ORDER BY sort,id").all();
      return json({ exported_at: new Date().toISOString(), links: results });
    }


    if (url.pathname === "/api/settings" && req.method === "PUT") {
      const body = await req.json().catch(() => ({}));
      for (const k of ["footer", "title", "subtitle", "search_ph", "filter_ph"]) {
        if (typeof body[k] === "string") {
          const v = body[k].trim().slice(0, 200);
          await db.prepare("INSERT OR REPLACE INTO settings(k,v) VALUES(?,?)").bind(k, v).run();
        }
      }
      return json({ ok: true });
    }

    if (url.pathname === "/api/password" && req.method === "POST") {
      const body = await req.json().catch(() => ({}));
      const np = String(body.new_password || "");
      if (np.length < 10) return json({ error: "新密码至少10位" }, 400);
      await db.prepare("INSERT OR REPLACE INTO settings(k,v) VALUES('admin_hash',?)")
        .bind(await sha256("nav-admin:" + np)).run();
      await db.prepare("DELETE FROM sessions").run();
      return json({ ok: true });
    }

    return json({ error: "not found" }, 404);
  },
};
