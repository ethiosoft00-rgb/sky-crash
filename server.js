// SKY CRASH - standalone crash game server on Supabase (Postgres).  /*PROTECTION-V1*/
// Run: node server.js
//   1st run: creates a .env file (Supabase URL, anon key, service key, DB password, port, secrets) and stops.
//   Fill in .env, then run again.
// Admins control LIMITS and MONITORING only. Nobody can change a round's outcome:
// the seed hash is published before bets open, and the seed is revealed after the crash.
import express from "express";
import http from "http";
import fs from "fs";
import path from "path";
import crypto from "crypto";
import { fileURLToPath } from "url";
import { WebSocketServer } from "ws";
import pg from "pg";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { createClient } from "@supabase/supabase-js";
import { mountWallet } from "./wallet.js";

const dir = path.dirname(fileURLToPath(import.meta.url));

/* ---------- .env: created FIRST if missing, then loaded ---------- */
const ENV_FILE = path.join(dir, ".env");
if (!fs.existsSync(ENV_FILE) && !process.env.SUPABASE_SERVICE_KEY) {
  fs.writeFileSync(ENV_FILE, [
    "SUPABASE_URL=https://YOUR-PROJECT-REF.supabase.co",
    "SUPABASE_ANON_KEY=PASTE-ANON-PUBLIC-KEY",
    "SUPABASE_SERVICE_KEY=PASTE-SERVICE-ROLE-KEY",
    "SUPABASE_DB_PASSWORD=PASTE-DATABASE-PASSWORD",
    "SUPABASE_POOLER_HOST=",
    "SUPABASE_DB_PORT=5432",
    "PORT=4000",
    "JWT_SECRET=" + crypto.randomBytes(32).toString("hex"),
    "ADMIN_USER=admin",
    "ADMIN_PASSWORD=" + crypto.randomBytes(9).toString("base64url"),
    ""
  ].join("\n"), { mode: 0o600 });
  console.log("\n.env was created in " + dir + "\nOpen it, paste your Supabase URL, anon key, service key and database password, then run: node server.js\n");
  process.exit(0);
}
for (const line of (fs.existsSync(ENV_FILE) ? fs.readFileSync(ENV_FILE, "utf8") : "").split(/\r?\n/)) {
  const m = line.match(/^\s*([A-Z0-9_]+)\s*=\s*(.*?)\s*$/);
  if (!m) continue;
  let v = m[2];
  if (/^(["']).*\1$/.test(v)) v = v.slice(1, -1);
  if (!(m[1] in process.env)) process.env[m[1]] = v;
}

const SECRET = process.env.JWT_SECRET || "";
if (SECRET.length < 32) { console.error("Set JWT_SECRET in .env (32+ characters)."); process.exit(1); }
const SB_URL = (process.env.SUPABASE_URL || "").trim().replace(/\/+$/, "");
const SB_SERVICE = (process.env.SUPABASE_SERVICE_KEY || "").trim();
const SB_ANON = (process.env.SUPABASE_ANON_KEY || "").trim();
if (!/^https:\/\/[a-z0-9]+\.supabase\.co$/i.test(SB_URL)) { console.error("Set SUPABASE_URL in .env (like https://abcdxyz.supabase.co)."); process.exit(1); }
if (!SB_SERVICE || /PASTE/.test(SB_SERVICE)) { console.error("Set SUPABASE_SERVICE_KEY in .env (Project Settings > API > service_role)."); process.exit(1); }
if (!SB_ANON || /PASTE/.test(SB_ANON)) console.warn("SUPABASE_ANON_KEY is not set. The server does not need it, but keep it in .env for your records.");

// Postgres connection string: DATABASE_URL if given, otherwise built from the Supabase URL + database password
function dbUrl() {
  if (process.env.DATABASE_URL && !/PASTE|YOUR-/.test(process.env.DATABASE_URL)) return process.env.DATABASE_URL;
  const ref = new URL(SB_URL).hostname.split(".")[0];
  const pw = process.env.SUPABASE_DB_PASSWORD || "";
  if (!pw || /PASTE/.test(pw)) { console.error("Set SUPABASE_DB_PASSWORD in .env (Project Settings > Database), or set DATABASE_URL."); process.exit(1); }
  const host = (process.env.SUPABASE_POOLER_HOST || "").trim();
  if (!host) {
    console.error("SUPABASE_POOLER_HOST is missing. Configure the Supabase Session Pooler host in Render.");
    process.exit(1);
  }
  console.log("Using Supabase Session Pooler:", host, "User:", `postgres.${ref}`);
  return `postgresql://postgres.${ref}:${encodeURIComponent(pw)}@${host}:${process.env.SUPABASE_DB_PORT||5432}/postgres`;
}

// Supabase REST client (service key = full access, server side ONLY, never send it to the browser)
const supabase = createClient(SB_URL, SB_SERVICE, { auth: { persistSession: false, autoRefreshToken: false } });

/* ---------- database (Postgres). bigint and numeric come back as JS numbers ---------- */
pg.types.setTypeParser(20, v => Number(v));
pg.types.setTypeParser(1700, v => parseFloat(v));
const pool = new pg.Pool({ connectionString: dbUrl(), max: Number(process.env.DB_POOL || 10),
  ssl: process.env.DB_SSL === "0" ? false : { rejectUnauthorized: false } });
pool.on("error", e => console.error("pg pool error:", e.message));
const toPg = s => { let i = 0; return s.replace(/\?/g, () => "$" + (++i)); }; // write ? in SQL, converted to $1, $2...
const run = (sql, args = [], c = pool) => c.query(toPg(sql), args);          // full result (rowCount, rows)
const q = async (sql, args = [], c = pool) => (await run(sql, args, c)).rows; // rows
const one = async (sql, args = [], c = pool) => (await q(sql, args, c))[0];   // first row or undefined
async function tx(fn) {
  const c = await pool.connect();
  try { await c.query("BEGIN"); const r = await fn(c); await c.query("COMMIT"); return r; }
  catch (e) { try { await c.query("ROLLBACK"); } catch { /* ignore */ } throw e; }
  finally { c.release(); }
}
// async route wrapper: any unexpected error becomes a clean 500 instead of crashing the server
const A = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(e => {
  console.error(e); if (!res.headersSent) res.status(500).json({ error: "Server error" });
});
const errMsg = e => (e instanceof Error ? (console.error(e), "Server error") : String(e));

/* ---------- phone numbers: 0911..., +251911... and 251911... are the same number ---------- */
function normPhone(x) {
  let p = String(x || "").replace(/\D/g, "");
  if (/^251\d{9}$/.test(p)) p = "0" + p.slice(3);
  return p;
}
async function findUsers(idf) {
  idf = String(idf || "").trim().slice(0, 60);
  if (!idf) return [];
  const byName = await q("SELECT * FROM users WHERE username=?", [idf]);
  if (byName.length) return byName;
  const ph = normPhone(idf);
  if (ph.length < 7) return [];
  const rows = await q("SELECT * FROM users WHERE phone_n=? OR contact=? LIMIT 5", [ph, idf]);
  for (const s of await q("SELECT * FROM users WHERE role!='player' AND contact IS NOT NULL AND contact!=''"))
    if (normPhone(s.contact) === ph && !rows.some(r => r.id === s.id)) rows.push(s);
  return rows;
}

/* ---------- settings (admin controlled, validated ranges, cached and refreshed) ---------- */
// newPlayerDays is 0 = the new-account bet limit is OFF (any player can bet any amount up to maxBet).
const DEF = { enabled: true, houseEdge: 0.03, minBet: 1, maxBet: 100000, maxWin: 1000000, maxMult: 1000,
  bettingMs: 6000, pauseMs: 3000, growth: 0.00006, startCredits: 0, maxBetsPerUser: 2,
  minDeposit: 50, minWithdraw: 100, maxWithdraw: 50000, agentMaxApprove: 0,
  referralTarget: 10, referralBonus: 100, referralNeedDeposit: 1, inviteLimit: 0,
  maxRoundPayout: 0, dailyLossStop: 0, lossStopFrom: 0, bankCash: 0, newPlayerDays: 0, newMaxBet: 10, newMaxWithdraw: 500,
  profitHours: 5, profitTargetPct: 3,
  cbeAccount: "1000676405058", boaAccount: "189018436", accName: "",
  tgSupport: "ELVORA_ZENIX", tgChannel: "https://t.me/trademarketg308" };
const RANGE = { houseEdge: [0, 0.2], minBet: [0.01, 1e6], maxBet: [0.01, 1e6], maxWin: [1, 1e8], maxMult: [1.1, 100000],
  bettingMs: [3000, 30000], pauseMs: [1000, 15000], growth: [0.00002, 0.0003], startCredits: [0, 1e6], maxBetsPerUser: [1, 2],
  minDeposit: [1, 1e7], minWithdraw: [1, 1e7], maxWithdraw: [1, 1e8], agentMaxApprove: [0, 1e8],
  referralTarget: [1, 1000], referralBonus: [0, 1e6], referralNeedDeposit: [0, 1], inviteLimit: [0, 100000],
  maxRoundPayout: [0, 1e8], dailyLossStop: [0, 1e8], lossStopFrom: [0, 1e15], bankCash: [0, 1e10],
  newPlayerDays: [0, 365], newMaxBet: [0.01, 1e6], newMaxWithdraw: [1, 1e8], profitHours: [1, 720], profitTargetPct: [0, 50] };
const STR = ["cbeAccount", "boaAccount", "accName", "tgSupport", "tgChannel"];
let SET = { ...DEF };
const getS = () => SET;
async function refreshS() {
  const s = { ...DEF };
  for (const r of await q("SELECT k,v FROM settings")) if (r.k in DEF) { try { s[r.k] = JSON.parse(r.v); } catch { /* keep default */ } }
  SET = s; return s;
}
const audit = (actor, action, detail, c) =>
  run("INSERT INTO audit(actor,action,detail,t) VALUES(?,?,?,?)", [actor, action, JSON.stringify(detail), Date.now()], c);

/* ---------- money helpers (integer cents) ---------- */
const toC = x => Math.round(Number(x) * 100);
const fmt = c => c / 100;
// Always call inside tx(). Locks the balance, refuses to go below zero, writes the ledger row.
async function move(c, uid, cents, type, note) {
  const r = await run("UPDATE users SET bal = bal + ? WHERE id = ? AND bal + ? >= 0 RETURNING bal", [cents, uid, cents], c);
  if (!r.rowCount) throw "Not enough credits";
  const bal = r.rows[0].bal;
  await run("INSERT INTO ledger(uid,type,amt,bal_after,note,t) VALUES(?,?,?,?,?,?)", [uid, type, cents, bal, note || "", Date.now()], c);
  return bal;
}

/* ---------- provably fair crash point ---------- */
// r = first 52 bits of HMAC-SHA256(serverSeed, roundId) as a fraction in [0,1)
// crash = max(1, floor(100 * (1 - edge) / (1 - r)) / 100)   -> expected return = 1 - edge
function crashPoint(seed, id, edge) {
  const h = crypto.createHmac("sha256", seed).update(String(id)).digest("hex");
  const r = parseInt(h.slice(0, 13), 16) / 2 ** 52;
  return Math.max(1, Math.floor((100 * (1 - edge)) / (1 - r)) / 100);
}

/* ---------- web server ---------- */
const app = express();
app.disable("x-powered-by");
if (process.env.TRUST_PROXY) app.set("trust proxy", 1);
app.use(express.json({ limit: "50kb" }));
app.use(express.static(path.join(dir, "public")));
const server = http.createServer(app);
const wss = new WebSocketServer({ server, path: "/ws", maxPayload: 2048 });

const tokOk = (d, u) => !u.pw_at || d.iat >= Math.floor(u.pw_at / 1000);
const auth = admin => async (req, res, next) => {
  let u = null;
  try {
    const d = jwt.verify((req.headers.authorization || "").slice(7), SECRET);
    u = await one("SELECT * FROM users WHERE id=?", [d.id]);
    if (!u || u.status !== "active" || !tokOk(d, u)) u = null;
  } catch { u = null; }
  if (!u) return res.status(401).json({ error: "Please log in" });
  if (admin && u.role !== "admin") return res.status(403).json({ error: "Admin only" });
  req.u = u; next();
};

// A higher loss limit only starts after 24 hours (a lower one is instant).
async function applyPending(u) {
  if (u.limit_at && u.limit_at <= Date.now()) {
    await run("UPDATE users SET loss_limit=COALESCE(pending_limit,0), pending_limit=NULL, limit_at=NULL WHERE id=?", [u.id]);
    return one("SELECT * FROM users WHERE id=?", [u.id]);
  }
  return u;
}
const pub = u => ({ id: u.id, username: u.username, role: u.role, balance: fmt(u.bal), lossLimit: fmt(u.loss_limit),
  pendingLimit: u.limit_at ? fmt(u.pending_limit || 0) : null, pendingAt: u.limit_at || 0, excludedUntil: u.excluded_until });
const mask = n => n.slice(0, 2) + "***" + n.slice(-1);
const fails = new Map(), regs = new Map(), forg = new Map();
setInterval(() => {
  const n = Date.now();
  for (const [k, v] of fails) if (n - v.t > 9e5) fails.delete(k);
  for (const [k, a] of forg) { const f = a.filter(t => n - t < 36e5); f.length ? forg.set(k, f) : forg.delete(k); }
  for (const [k, a] of regs) { const f = a.filter(t => n - t < 36e5); f.length ? regs.set(k, f) : regs.delete(k); }
}, 6e4).unref();
const token = u => jwt.sign({ id: u.id }, SECRET, { expiresIn: "12h" });

/* ---------- referral program ---------- */
const newInviteCode = async () => {
  for (let i = 0; i < 30; i++) {
    const c = crypto.randomBytes(5).toString("hex").toUpperCase().slice(0, 8); // 8 chars; agent codes are 6
    if (!(await one("SELECT 1 FROM users WHERE invite_code=?", [c]))) return c;
  }
  throw new Error("Could not make an invite code");
};
const inviteCount = async id => (await one("SELECT COUNT(*) n FROM users WHERE invited_by=?", [id])).n;
// Pays the bonus for every full group of referralTarget qualified friends. Call inside tx().
async function refCheck(c, inviterId) {
  if (!inviterId) return;
  const s = getS();
  const inv = await one("SELECT id,ref_paid FROM users WHERE id=? AND role='player' FOR UPDATE", [inviterId], c);
  if (!inv || !(s.referralBonus > 0)) return;
  const cnt = (await one("SELECT COUNT(*) n FROM users WHERE invited_by=? AND qualified=1", [inviterId], c)).n;
  const due = Math.floor(cnt / s.referralTarget) - (inv.ref_paid || 0);
  if (due > 0) {
    await move(c, inviterId, toC(s.referralBonus) * due, "bonus", `Referral bonus: ${due} x ${s.referralTarget} friends`);
    await run("UPDATE users SET ref_paid=ref_paid+? WHERE id=?", [due, inviterId], c);
    await audit("system", "REFERRAL_BONUS", { uid: inviterId, rewards: due, amount: s.referralBonus * due }, c);
  }
}
async function qualify(c, uid) {
  const u = await one("SELECT invited_by,qualified FROM users WHERE id=?", [uid], c);
  if (!u || !u.invited_by || u.qualified) return;
  await run("UPDATE users SET qualified=1 WHERE id=?", [uid], c);
  await refCheck(c, u.invited_by);
}

app.post("/api/register", A(async (req, res) => {
  const { username = "", password = "", ref = "" } = req.body;
  if (req.body.adult !== true) return res.status(400).json({ error: "You must confirm you are 18 or older" });
  const phone = normPhone(req.body.contact);
  if (!/^\d{9,15}$/.test(phone)) return res.status(400).json({ error: "Enter a valid phone number" });
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return res.status(400).json({ error: "Username: 3-20 letters, numbers or _" });
  if (String(password).length < 8) return res.status(400).json({ error: "Password needs 8+ characters" });
  if (await one("SELECT 1 FROM users WHERE phone_n=?", [phone])) return res.status(409).json({ error: "This phone number is already registered. Log in instead." });
  const contact = String(req.body.contact || "").trim().slice(0, 40);
  const code = String(ref || "").trim().toUpperCase();
  let inviter = null, agent = null;
  if (code) {
    inviter = await one("SELECT id,invite_limit,agent_id FROM users WHERE invite_code=? AND role='player' AND status='active'", [code]);
    if (!inviter) agent = await one("SELECT id FROM users WHERE ref_code=? AND role='agent' AND status='active'", [code]);
    if (!inviter && !agent) return res.status(400).json({ error: "Invite or agent code not found" });
    if (inviter) {
      const lim = inviter.invite_limit ?? getS().inviteLimit;
      if (lim > 0 && (await inviteCount(inviter.id)) >= lim) return res.status(400).json({ error: "This invite code has reached its invite limit" });
    }
  }
  const now = Date.now(), recent = (regs.get(req.ip) || []).filter(t => now - t < 36e5);
  if (recent.length >= 5) return res.status(429).json({ error: "Too many new accounts from this connection. Try again later." });
  const hash = await bcrypt.hash(String(password), 10);
  const inviteCode = await newInviteCode();
  try {
    const id = await tx(async c => {
      if (await one("SELECT 1 FROM users WHERE phone_n=?", [phone], c)) throw "phone";
      const agentId = agent ? agent.id : inviter ? inviter.agent_id : null; // invited friends stay with the inviter's agent
      const r = await one("INSERT INTO users(username,pass,created,contact,phone_n,invite_code,invited_by,agent_id,signup_ip) VALUES(?,?,?,?,?,?,?,?,?) RETURNING id",
        [username, hash, Date.now(), contact, phone, inviteCode, inviter ? inviter.id : null, agentId || null, req.ip || ""], c);
      const sc = toC(getS().startCredits);
      if (sc > 0) await move(c, r.id, sc, "bonus", "Starting credits");
      if (inviter && !getS().referralNeedDeposit) await qualify(c, r.id);
      return r.id;
    });
    regs.set(req.ip, [...recent, now]);
    res.json({ token: token({ id }) });
  } catch (e) {
    if (e === "phone") return res.status(409).json({ error: "This phone number is already registered. Log in instead." });
    if (e && e.code === "23505") return res.status(409).json({ error: "Username already taken" });
    throw e;
  }
}));

app.post("/api/login", A(async (req, res) => {
  const k = req.ip, f = fails.get(k);
  if (f && f.n >= 10 && Date.now() - f.t < 9e5) return res.status(429).json({ error: "Too many attempts. Try again in 15 minutes." });
  const pw = String(req.body.password || "");
  let u = null;
  for (const c of await findUsers(req.body.username)) {
    if (await bcrypt.compare(pw, c.pass)) { u = c; break; }
  }
  if (!u) {
    fails.set(k, { n: (f && Date.now() - f.t < 9e5 ? f.n : 0) + 1, t: Date.now() });
    return res.status(401).json({ error: "Wrong phone number or password" });
  }
  if (u.status !== "active") return res.status(403).json({ error: "Account is not active" });
  fails.delete(k);
  await run("UPDATE users SET last_login=? WHERE id=?", [Date.now(), u.id]);
  res.json({ token: token(u), user: pub(u) });
}));

app.post("/api/forgot", A(async (req, res) => {
  const now = Date.now(), a = (forg.get(req.ip) || []).filter(t => now - t < 36e5);
  if (a.length >= 5) return res.status(429).json({ error: "Too many requests. Try again later." });
  forg.set(req.ip, [...a, now]);
  const username = String(req.body.username || "").trim(), contact = String(req.body.contact || "").trim().slice(0, 60);
  const note = String(req.body.note || "").trim().slice(0, 200);
  const ph = normPhone(contact);
  let u = null, byPhone = false;
  if (username) u = await one("SELECT id,username,contact,role FROM users WHERE username=?", [username]);
  if (!u && ph.length >= 7) { u = await one("SELECT id,username,contact,role FROM users WHERE phone_n=?", [ph]); byPhone = !!u; }
  if (u && u.role === "player" && !(await one("SELECT 1 FROM resets WHERE uid=? AND status='pending'", [u.id]))) {
    const matched = byPhone || (u.contact && ph && normPhone(u.contact) === ph) ? 1 : 0;
    await run("INSERT INTO resets(uid,username,contact,note,matched,t) VALUES(?,?,?,?,?,?)", [u.id, u.username, contact, note, matched, now]);
  }
  res.json({ ok: true }); // same answer whether or not the account exists
}));
app.post("/api/password", auth(), A(async (req, res) => {
  const n = String(req.body.new || "");
  if (req.u.role === "admin") {
    const resetCode = String(process.env.ADMIN_RESET_CODE || "");
    const submittedCode = String(req.body.resetCode || "");
    if (!resetCode || submittedCode !== resetCode) {
      return res.status(403).json({ error: "Invalid admin reset code" });
    }
  }
  if (n.length < 8) return res.status(400).json({ error: "New password needs 8+ characters" });
  if (!(await bcrypt.compare(String(req.body.old || ""), req.u.pass))) return res.status(400).json({ error: "Current password is wrong" });
  await run("UPDATE users SET pass=?, pw_at=? WHERE id=?", [await bcrypt.hash(n, 10), Date.now(), req.u.id]);
  res.json({ ok: true, token: token(req.u) });
}));

app.get("/api/me", auth(), A(async (req, res) => res.json(pub(await applyPending(req.u)))));
app.post("/api/limits", auth(), A(async (req, res) => {
  const u = await applyPending(req.u), now = Date.now();
  const ll = Math.max(0, toC(req.body.lossLimit || 0)), ex = Number(req.body.excludeHours || 0);
  if (!Number.isSafeInteger(ll) || !Number.isFinite(ex)) return res.status(400).json({ error: "Invalid number" });
  let note = "Saved.";
  const loosening = u.loss_limit > 0 && (ll === 0 || ll > u.loss_limit);
  if (loosening) {
    await run("UPDATE users SET pending_limit=?, limit_at=? WHERE id=?", [ll, now + 864e5, u.id]);
    note = "A higher limit starts in 24 hours. Lower limits apply immediately.";
  } else {
    await run("UPDATE users SET loss_limit=?, pending_limit=NULL, limit_at=NULL WHERE id=?", [ll, u.id]);
  }
  if (ex > 0) { // a break can only be extended, never shortened
    await run("UPDATE users SET excluded_until=? WHERE id=?", [Math.max(u.excluded_until, now + Math.min(ex, 24 * 365) * 36e5), u.id]);
  }
  res.json({ ok: true, note });
}));
app.get("/api/mybets", auth(), A(async (req, res) =>
  res.json(await q("SELECT id,rid,amt/100.0 AS amt,cash,pay/100.0 AS pay,status,t FROM bets WHERE uid=? ORDER BY id DESC LIMIT 50", [req.u.id]))));
app.get("/api/rounds", A(async (req, res) =>
  res.json(await q("SELECT id,hash,seed,edge,crash FROM rounds WHERE revealed=1 ORDER BY id DESC LIMIT 30"))));

/* ---------- public contact links (Telegram support + channel, editable by admins in settings) ---------- */
app.get("/api/contact", (req, res) => {
  const s = getS();
  res.json({ support: s.tgSupport ? "https://t.me/" + s.tgSupport : "", channel: s.tgChannel || "" });
});

/* ---------- wallet, payments, agents (see wallet.js) ---------- */
mountWallet({ app, q, run, one, tx, auth, move, toC, fmt, audit, getS, bcrypt, onDeposit: qualify, A, errMsg });

/* ---------- admin API ---------- */
const adm = auth(true);
app.get("/api/admin/settings", adm, (req, res) => res.json({ settings: getS(), range: RANGE }));
app.put("/api/admin/settings", adm, A(async (req, res) => {
  const cur = await refreshS(), next = { ...cur };
  for (const [k, v] of Object.entries(req.body || {})) {
    if (!(k in DEF)) continue;
    if (k === "enabled") { next[k] = !!v; continue; }
    if (STR.includes(k)) {
      let sv = String(v).trim().slice(0, 80);
      if (k === "tgSupport") sv = sv.replace(/^https?:\/\/t\.me\//i, "").replace(/^@/, "");
      if (k === "tgSupport" && sv && !/^[A-Za-z0-9_]{3,40}$/.test(sv)) return res.status(400).json({ error: "Telegram username: letters, numbers or _" });
      if (k === "tgChannel" && sv && !/^https:\/\/t\.me\/[A-Za-z0-9_+\/-]{2,70}$/.test(sv)) return res.status(400).json({ error: "Channel link must look like https://t.me/YourChannel" });
      next[k] = sv; continue;
    }
    const n = Number(v), [lo, hi] = RANGE[k];
    if (!Number.isFinite(n) || n < lo || n > hi) return res.status(400).json({ error: `${k} must be between ${lo} and ${hi}` });
    next[k] = n;
  }
  if (next.minBet > next.maxBet) return res.status(400).json({ error: "Min bet cannot exceed max bet" });
  if (next.maxWin < next.maxBet * 2) return res.status(400).json({ error: "Max win must be at least 2x max bet" });
  if (next.minWithdraw > next.maxWithdraw) return res.status(400).json({ error: "Min withdrawal cannot exceed max withdrawal" });
  if (next.maxRoundPayout > 0 && next.maxRoundPayout < next.maxWin) return res.status(400).json({ error: "Round payout cap must be 0 (off) or at least the max win" });
  if (!cur.enabled && next.enabled) next.lossStopFrom = Date.now(); // loss counter restarts when the game is turned back on
  for (const k of Object.keys(DEF)) if (next[k] !== cur[k]) {
    await run("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", [k, JSON.stringify(next[k])]);
    await audit(req.u.username, "SETTING", { k, from: cur[k], to: next[k] });
  }
  res.json({ settings: await refreshS(), note: "Saved. House edge and speed apply from the next round; everything else applies within seconds." });
}));
app.get("/api/admin/stats", adm, A(async (req, res) => {
  const qs = async since => {
    const r = await one("SELECT COUNT(*) rounds, COALESCE(SUM(turnover),0) turnover, COALESCE(SUM(paid),0) paid FROM rounds WHERE t>=? AND revealed=1", [since]);
    return { rounds: r.rounds, turnover: fmt(r.turnover), paid: fmt(r.paid), ggr: fmt(r.turnover - r.paid), rtp: r.turnover ? +(r.paid / r.turnover * 100).toFixed(2) : null };
  };
  const day = 864e5, t0 = new Date().setHours(0, 0, 0, 0);
  const liab = await one("SELECT COALESCE(SUM(bal),0) s, COUNT(*) n FROM users WHERE role='player'");
  res.json({ today: await qs(t0), days7: await qs(Date.now() - 7 * day), all: await qs(0), players: liab.n, creditsHeld: fmt(liab.s) });
}));
app.get("/api/admin/users", adm, A(async (req, res) =>
  res.json(await q('SELECT id,username,role,status,bal/100.0 AS bal,loss_limit/100.0 AS "lossLimit",created FROM users ORDER BY id DESC LIMIT 300'))));
app.post("/api/admin/users/:id/status", adm, A(async (req, res) => {
  const s = req.body.status, id = +req.params.id;
  if (!["active", "banned"].includes(s)) return res.status(400).json({ error: "Invalid status" });
  const r = await run("UPDATE users SET status=? WHERE id=? AND role='player'", [s, id]);
  if (!r.rowCount) return res.status(404).json({ error: "Player not found" });
  await audit(req.u.username, "USER_STATUS", { id, s }); res.json({ ok: true });
}));
app.post("/api/admin/users/:id/credit", adm, A(async (req, res) => {
  const c = toC(req.body.amount), id = +req.params.id, note = String(req.body.note || "").slice(0, 200);
  if (!c || !Number.isSafeInteger(c)) return res.status(400).json({ error: "Enter an amount" });
  if (!(await one("SELECT 1 FROM users WHERE id=?", [id]))) return res.status(404).json({ error: "User not found" });
  try {
    const bal = await tx(c2 => move(c2, id, c, "admin", note || "Admin adjustment"));
    await audit(req.u.username, "CREDIT_ADJUST", { id, amount: fmt(c), note }); res.json({ balance: fmt(bal) });
  } catch (e) { res.status(400).json({ error: errMsg(e) }); }
}));
app.get("/api/admin/rounds", adm, A(async (req, res) =>
  res.json((await q("SELECT id,hash,CASE WHEN revealed=1 THEN seed END AS seed,edge,crash,bets,turnover/100.0 AS turnover,paid/100.0 AS paid,t FROM rounds ORDER BY id DESC LIMIT 100"))
    .map(r => ({ ...r, crash: r.seed ? r.crash : null })))));
app.get("/api/admin/ledger", adm, A(async (req, res) =>
  res.json(await q("SELECT l.id,u.username,l.type,l.amt/100.0 AS amt,l.bal_after/100.0 AS bal_after,l.note,l.t FROM ledger l JOIN users u ON u.id=l.uid ORDER BY l.id DESC LIMIT 200"))));
app.get("/api/admin/audit", adm, A(async (req, res) => res.json(await q("SELECT * FROM audit ORDER BY id DESC LIMIT 200"))));

/* ---------- loss protection: bankroll, profit tracker, abuse review ---------- */
app.get("/api/admin/bankroll", adm, A(async (req, res) => {
  const s = getS();
  const held = (await one("SELECT COALESCE(SUM(bal),0) s FROM users WHERE role='player'")).s;
  const pend = (await one("SELECT COALESCE(SUM(amt),0) s FROM payments WHERE type='withdraw' AND status='pending'")).s; // already taken out of balances
  const owed = held + pend, cash = toC(s.bankCash), gap = cash - owed;
  res.json({ cash: fmt(cash), held: fmt(held), pending: fmt(pend), owed: fmt(owed), gap: fmt(gap),
    status: s.bankCash <= 0 ? "unset" : gap < 0 ? "short" : gap < owed * 0.2 ? "low" : "ok" });
}));
app.get("/api/admin/profit", adm, A(async (req, res) => {
  const s = getS(), since = Date.now() - s.profitHours * 36e5;
  const r = await one("SELECT COUNT(*) rounds, COALESCE(SUM(turnover),0) t, COALESCE(SUM(paid),0) p FROM rounds WHERE t>=? AND revealed=1", [since]);
  const profit = r.t - r.p, pct = r.t ? +(profit / r.t * 100).toFixed(2) : null;
  res.json({ hours: s.profitHours, target: s.profitTargetPct, rounds: r.rounds, turnover: fmt(r.t), paid: fmt(r.p),
    profit: fmt(profit), pct, status: pct === null ? "no_data" : pct >= s.profitTargetPct ? "on_target" : "behind" });
}));
app.get("/api/admin/abuse", adm, A(async (req, res) => {
  const ips = (await q(`SELECT signup_ip AS ip, COUNT(*) AS n, string_agg(username, ', ') AS names FROM users
    WHERE role='player' AND signup_ip IS NOT NULL AND signup_ip!='' GROUP BY signup_ip HAVING COUNT(*)>=3 ORDER BY n DESC LIMIT 100`))
    .map(r => ({ ...r, names: String(r.names).slice(0, 200) }));
  const farm = await q(`SELECT u.id, u.username, COUNT(c.id) AS invited, COALESCE(SUM(c.qualified),0) AS qualified,
    SUM(CASE WHEN NOT EXISTS (SELECT 1 FROM bets b WHERE b.uid=c.id) THEN 1 ELSE 0 END) AS nobets
    FROM users u JOIN users c ON c.invited_by=u.id GROUP BY u.id, u.username
    HAVING COUNT(c.id)>=5 AND SUM(CASE WHEN NOT EXISTS (SELECT 1 FROM bets b WHERE b.uid=c.id) THEN 1 ELSE 0 END)::float / COUNT(c.id) >= 0.6
    ORDER BY invited DESC LIMIT 100`);
  res.json({ ips, farm });
}));

/* ---------- player team page ---------- */
app.get("/api/team/me", auth(), A(async (req, res) => {
  const u = req.u;
  if (u.role !== "player") return res.status(403).json({ error: "Players only" });
  let code = u.invite_code;
  if (!code) { code = await newInviteCode(); await run("UPDATE users SET invite_code=? WHERE id=?", [code, u.id]); }
  const s = getS();
  const friends = (await q("SELECT username,qualified,created FROM users WHERE invited_by=? ORDER BY id DESC LIMIT 300", [u.id]))
    .map(f => ({ name: mask(f.username), qualified: !!f.qualified, joined: f.created }));
  const c = await one("SELECT COUNT(*) n, COALESCE(SUM(qualified),0) q FROM users WHERE invited_by=?", [u.id]);
  res.json({ code, invited: c.n, qualified: c.q, target: s.referralTarget, bonus: s.referralBonus, needDeposit: !!s.referralNeedDeposit,
    rewards: u.ref_paid || 0, limit: u.invite_limit ?? s.inviteLimit, friends });
}));

/* ---------- public winners board ---------- */
const EAT = 3 * 36e5, lcache = new Map(); // boards reset at midnight East Africa Time
async function leaders(period) {
  const hit = lcache.get(period);
  if (hit && Date.now() - hit.t < 10000) return hit.v;
  const now = Date.now(), dayStart = Math.floor((now + EAT) / 864e5) * 864e5 - EAT;
  const since = period === "day" ? dayStart : period === "week" ? now - 7 * 864e5 : 0;
  const top = (await q(`SELECT u.username, SUM(b.pay-b.amt) AS profit, COUNT(*) AS bets, MAX(b.cash) AS best FROM bets b JOIN users u ON u.id=b.uid
    WHERE b.t>=? AND b.status IN ('won','lost') AND u.role='player' GROUP BY b.uid, u.username HAVING SUM(b.pay-b.amt)>0 ORDER BY profit DESC LIMIT 20`, [since]))
    .map(r => ({ name: mask(r.username), profit: fmt(r.profit), bets: r.bets, best: r.best }));
  const big = (await q(`SELECT u.username, b.amt, b.pay, b.cash, b.t FROM bets b JOIN users u ON u.id=b.uid
    WHERE b.t>=? AND b.status='won' AND u.role='player' ORDER BY b.pay DESC LIMIT 10`, [since]))
    .map(r => ({ name: mask(r.username), bet: fmt(r.amt), win: fmt(r.pay), x: r.cash, t: r.t }));
  const v = { period, top, big, resetAt: dayStart + 864e5, now };
  lcache.set(period, { t: now, v });
  return v;
}
app.get("/api/leaders", A(async (req, res) => res.json(await leaders(["day", "week", "all"].includes(req.query.period) ? req.query.period : "day"))));

/* ---------- admin: see player, reset password, team ---------- */
const depSql = "(SELECT COALESCE(SUM(amt),0) FROM payments WHERE uid=u.id AND type='deposit' AND status='approved')";
app.get("/api/admin/users/:id/detail", adm, A(async (req, res) => {
  const u = await one(`SELECT u.id,u.username,u.role,u.status,u.contact,u.created,u.last_login,u.bal/100.0 AS bal,u.invite_code,u.invite_limit,
    iv.username AS inviter, ag.username AS agent,
    (SELECT COUNT(*) FROM users WHERE invited_by=u.id) AS invited,
    (SELECT COUNT(*) FROM users WHERE invited_by=u.id AND qualified=1) AS qualified,
    ${depSql}/100.0 AS deposits,
    (SELECT COALESCE(SUM(amt),0) FROM payments WHERE uid=u.id AND type='withdraw' AND status='approved')/100.0 AS withdrawals,
    (SELECT COALESCE(SUM(amt),0) FROM bets WHERE uid=u.id)/100.0 AS wagered,
    (SELECT COALESCE(SUM(pay-amt),0) FROM bets WHERE uid=u.id AND status IN ('won','lost'))/100.0 AS profit
    FROM users u LEFT JOIN users iv ON iv.id=u.invited_by LEFT JOIN users ag ON ag.id=u.agent_id WHERE u.id=?`, [+req.params.id]);
  if (!u) return res.status(404).json({ error: "User not found" });
  res.json(u);
}));
app.post("/api/admin/users/:id/reset-password", adm, A(async (req, res) => {
  const id = +req.params.id, u = await one("SELECT id,username,role FROM users WHERE id=?", [id]);
  if (!u || u.role === "admin") return res.status(404).json({ error: "User not found" });
  let pw = String(req.body.password || "").trim();
  if (pw && pw.length < 8) return res.status(400).json({ error: "Password needs 8+ characters" });
  if (!pw) pw = crypto.randomBytes(9).toString("base64url").slice(0, 10);
  await run("UPDATE users SET pass=?, pw_at=? WHERE id=?", [await bcrypt.hash(pw, 10), Date.now(), id]);
  await run("UPDATE resets SET status='done', handled_by=?, t2=? WHERE uid=? AND status='pending'", [req.u.username, Date.now(), id]);
  await audit(req.u.username, "PASSWORD_RESET", { id, username: u.username });
  res.json({ password: pw });
}));
app.get("/api/admin/resets", adm, A(async (req, res) =>
  res.json(await q(`SELECT r.id,r.uid,r.username,r.contact,u.contact AS registered,r.note,r.matched,r.status,r.handled_by,r.t,r.t2
    FROM resets r LEFT JOIN users u ON u.id=r.uid WHERE (?::text='all' OR r.status='pending') ORDER BY r.id DESC LIMIT 200`, [req.query.status === "all" ? "all" : "pending"]))));
app.post("/api/admin/resets/:id/dismiss", adm, A(async (req, res) => {
  const r = await run("UPDATE resets SET status='dismissed', handled_by=?, t2=? WHERE id=? AND status='pending'", [req.u.username, Date.now(), +req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: "Request not found" });
  res.json({ ok: true });
}));
app.get("/api/admin/team", adm, A(async (req, res) => {
  const dp = "LEFT JOIN (SELECT uid, SUM(amt) AS d FROM payments WHERE type='deposit' AND status='approved' GROUP BY uid) dp ON dp.uid=c.id";
  const inviters = await q(`SELECT u.id,u.username,u.invite_code AS code,u.invite_limit AS lim,u.ref_paid AS paid,
    COUNT(c.id) AS invited, COALESCE(SUM(c.qualified),0) AS qualified, COALESCE(SUM(dp.d),0)/100.0 AS deposits, COALESCE(SUM(c.bal),0)/100.0 AS balance
    FROM users u JOIN users c ON c.invited_by=u.id ${dp} GROUP BY u.id ORDER BY invited DESC LIMIT 300`);
  const links = await q(`SELECT c.id,c.username AS invitee,iv.username AS inviter,c.qualified,c.created,c.bal/100.0 AS bal,COALESCE(dp.d,0)/100.0 AS deposits
    FROM users c JOIN users iv ON iv.id=c.invited_by ${dp} ORDER BY c.id DESC LIMIT 300`);
  const s = getS();
  res.json({ inviters, links, defaultLimit: s.inviteLimit, target: s.referralTarget, bonus: s.referralBonus });
}));
app.post("/api/admin/users/:id/invite-limit", adm, A(async (req, res) => { // empty = use the default, 0 = unlimited
  const v = req.body.limit, lim = v === null || v === "" || v === undefined ? null : Math.floor(Number(v));
  if (lim !== null && !(lim >= 0 && lim <= 100000)) return res.status(400).json({ error: "Limit must be 0-100000" });
  const r = await run("UPDATE users SET invite_limit=? WHERE id=? AND role='player'", [lim, +req.params.id]);
  if (!r.rowCount) return res.status(404).json({ error: "Player not found" });
  await audit(req.u.username, "INVITE_LIMIT", { id: +req.params.id, limit: lim });
  res.json({ ok: true });
}));

/* ---------- round engine ---------- */
// Everything that changes a round (bets, cash-outs, start/end of flight) runs one at a time through serial().
let chain = Promise.resolve();
const serial = fn => { const r = chain.then(fn); chain = r.catch(() => {}); return r; };

let S = { ...DEF }, R = null;
const socks = new Map(); // uid -> Set(ws)
const sendTo = (ws, o) => ws.readyState === 1 && ws.send(JSON.stringify(o));
const bcast = o => { const s = JSON.stringify(o); for (const c of wss.clients) if (c.readyState === 1) c.send(s); };
const tell = (uid, o) => { for (const w of socks.get(uid) || []) sendTo(w, o); };
const balOf = async uid => fmt((await one("SELECT bal FROM users WHERE id=?", [uid])).bal);
const dayStartEAT = () => Math.floor((Date.now() + EAT) / 864e5) * 864e5 - EAT;

async function startBetting() {
  try {
    S = await refreshS();
    // Daily loss stop: pauses the game openly when the house is down by the limit (never changes a round's result)
    if (S.enabled && S.dailyLossStop > 0) {
      const since = Math.max(dayStartEAT(), S.lossStopFrom || 0);
      const lr = await one("SELECT COALESCE(SUM(turnover),0) t, COALESCE(SUM(paid),0) p FROM rounds WHERE t>=? AND revealed=1", [since]);
      if (lr.p - lr.t >= toC(S.dailyLossStop)) {
        await run("INSERT INTO settings(k,v) VALUES('enabled','false') ON CONFLICT(k) DO UPDATE SET v=excluded.v");
        await audit("system", "AUTO_PAUSE", { houseLoss: fmt(lr.p - lr.t), limit: S.dailyLossStop });
        S = await refreshS();
      }
    }
    if (!S.enabled) { R = null; bcast({ t: "idle" }); return setTimeout(startBetting, 2000); }
    const seed = crypto.randomBytes(32).toString("hex");
    const hash = crypto.createHash("sha256").update(seed).digest("hex");
    const id = (await one("INSERT INTO rounds(seed,hash,edge,t) VALUES(?,?,?,?) RETURNING id", [seed, hash, S.houseEdge, Date.now()])).id;
    const crash = Math.min(crashPoint(seed, id, S.houseEdge), S.maxMult);
    await run("UPDATE rounds SET crash=? WHERE id=?", [crash, id]);
    const rd = { id, seed, hash, crash, state: "betting", endsAt: Date.now() + S.bettingMs, growth: S.growth, maxWinC: toC(S.maxWin),
      roundCapC: toC(S.maxRoundPayout), paidC: 0, ending: false, bets: new Map() };
    R = rd;
    // "left" (ms remaining) is sent instead of a server timestamp, so client clock differences do not matter
    bcast({ t: "betting", id, hash, edge: S.houseEdge, left: S.bettingMs, minBet: S.minBet, maxBet: S.maxBet });
    setTimeout(() => serial(() => startFlying(rd)).catch(e => console.error(e)), S.bettingMs);
  } catch (e) { console.error("round start failed:", e.message); setTimeout(startBetting, 3000); }
}
function startFlying(rd) {
  rd.state = "flying"; rd.startAt = Date.now();
  bcast({ t: "fly", growth: rd.growth });
  rd.timer = setInterval(() => tick(rd), 50);
}
function tick(rd) {
  if (rd !== R || rd.state !== "flying" || rd.ending) return;
  const raw = Math.exp(rd.growth * (Date.now() - rd.startAt));
  for (const b of rd.bets.values()) {
    if (b.done || b.queued) continue;
    const cap = Math.floor((100 * rd.maxWinC) / b.amt) / 100;
    const target = Math.min(b.auto || Infinity, cap);
    if (target >= 1 && target < rd.crash && raw >= target) { b.queued = true; serial(() => win(rd, b, target)).catch(e => console.error(e)); }
  }
  if (raw >= rd.crash) {
    rd.ending = true; clearInterval(rd.timer);
    serial(() => endRound(rd)).catch(e => { console.error("end round failed:", e.message); setTimeout(startBetting, 3000); });
  } else bcast({ t: "tick", x: Math.floor(raw * 100) / 100 });
}
// One SQL statement = one atomic step: mark the bet won, add to the round total, pay the player, write the ledger.
async function win(rd, b, x) {
  if (b.done) return;
  let pay = Math.min(Math.floor(b.amt * Math.round(x * 100) / 100), rd.maxWinC); // integer math: no lost cents
  if (rd.roundCapC > 0) pay = Math.max(0, Math.min(pay, rd.roundCapC - rd.paidC)); // per-round payout cap, first come first served
  let bal;
  try {
    const r = await run(`WITH b AS (UPDATE bets SET status='won', cash=$1::float8, pay=$2::bigint WHERE id=$3::bigint AND status='active' RETURNING uid),
      r AS (UPDATE rounds SET paid=paid+$2::bigint WHERE id=$4::bigint AND EXISTS (SELECT 1 FROM b) RETURNING id),
      u AS (UPDATE users SET bal=bal+$2::bigint WHERE id=(SELECT uid FROM b) RETURNING id, bal)
      INSERT INTO ledger(uid,type,amt,bal_after,note,t) SELECT u.id,'win',$2::bigint,u.bal,$5::text,$6::bigint FROM u RETURNING bal_after`,
      [x, pay, b.id, rd.id, `round ${rd.id} @ ${x}x`, Date.now()]);
    if (!r.rowCount) { b.done = true; return; } // already settled
    bal = r.rows[0].bal_after;
  } catch (e) { console.error("win failed:", e.message); b.queued = false; return; }
  rd.paidC += pay; b.done = true;
  bcast({ t: "win", name: mask(b.name), x, pay: fmt(pay) });
  tell(b.uid, { t: "mywin", id: b.id, x, pay: fmt(pay), bal: fmt(bal) });
}
async function endRound(rd) {
  clearInterval(rd.timer); rd.state = "crashed";
  await run("UPDATE bets SET status='lost' WHERE rid=? AND status='active'", [rd.id]);
  for (const b of rd.bets.values()) if (!b.done) tell(b.uid, { t: "mylost", id: b.id });
  await run("UPDATE rounds SET revealed=1 WHERE id=?", [rd.id]);
  bcast({ t: "crash", id: rd.id, x: rd.crash, seed: rd.seed, hash: rd.hash });
  setTimeout(startBetting, S.pauseMs);
}
async function placeBet(ws, m) {
  const rd = R;
  if (!rd || rd.state !== "betting" || Date.now() >= rd.endsAt) return "Betting is closed";
  const row = await one("SELECT * FROM users WHERE id=?", [ws.uid]);
  if (!row || row.status !== "active") return "Account is not active";
  const u = await applyPending(row);
  if (u.excluded_until > Date.now()) return "Your break is active. You cannot bet right now.";
  const c = toC(m.amount), slot = m.slot === 1 ? 1 : 0;
  const auto = m.auto ? Math.floor(Number(m.auto) * 100 + 1e-6) / 100 : null;
  if (!(c >= toC(S.minBet) && c <= toC(S.maxBet))) return `Bet must be between ${S.minBet} and ${S.maxBet}`;
  // (the old "new accounts can only bet a few birr" rule was removed: every player can bet any amount)
  if (auto !== null && !(auto >= 1.01 && auto <= S.maxMult)) return "Auto cash-out must be 1.01 or higher";
  const mineNow = [...rd.bets.values()].filter(b => b.uid === u.id);
  if (mineNow.length >= S.maxBetsPerUser) return "Bet limit for this round reached";
  if (mineNow.some(b => b.slot === slot)) return "This bet is already placed";
  if (u.loss_limit > 0) {
    const l = (await one("SELECT COALESCE(SUM(amt-pay),0) s FROM bets WHERE uid=? AND t>? AND status!='refunded'", [u.id, Date.now() - 864e5])).s;
    if (l + c > u.loss_limit) return "Your 24-hour loss limit would be exceeded";
  }
  // One SQL statement = one atomic step: take the stake, record the bet, update the round, write the ledger.
  const r = await run(`WITH u AS (UPDATE users SET bal=bal-$1::bigint WHERE id=$2::bigint AND bal>=$1::bigint RETURNING id, bal),
      b AS (INSERT INTO bets(rid,uid,amt,auto,t) SELECT $3::bigint,u.id,$1::bigint,$4::float8,$5::bigint FROM u RETURNING id),
      r AS (UPDATE rounds SET bets=bets+1, turnover=turnover+$1::bigint WHERE id=$3::bigint AND EXISTS (SELECT 1 FROM b) RETURNING id),
      l AS (INSERT INTO ledger(uid,type,amt,bal_after,note,t) SELECT u.id,'bet',-$1::bigint,u.bal,$6::text,$5::bigint FROM u RETURNING id)
    SELECT b.id AS id, u.bal AS bal FROM b, u`, [c, u.id, rd.id, auto, Date.now(), `round ${rd.id}`]);
  if (!r.rowCount) return "Not enough credits";
  const out = r.rows[0];
  rd.bets.set(out.id, { id: out.id, uid: u.id, amt: c, auto, slot, name: u.username, done: false, queued: false });
  sendTo(ws, { t: "mybet", slot, id: out.id, amt: fmt(c), bal: fmt(out.bal) });
  bcast({ t: "bet", name: mask(u.username), amt: fmt(c) });
  return null;
}
function cashout(ws, id) {
  const rd = R, b = rd && rd.bets.get(id);
  if (!b || b.uid !== ws.uid || b.done || b.queued || rd.state !== "flying" || rd.ending) return "Cannot cash out";
  const x = Math.floor(Math.exp(rd.growth * (Date.now() - rd.startAt)) * 100) / 100;
  if (x >= rd.crash) return "Too late";
  b.queued = true;
  serial(() => win(rd, b, x)).catch(e => { console.error(e); b.queued = false; });
  return null;
}

wss.on("connection", async (ws, req) => {
  try {
    const d = jwt.verify(new URL(req.url, "http://x").searchParams.get("token"), SECRET);
    const u = await one("SELECT * FROM users WHERE id=? AND status='active'", [d.id]);
    if (!u || !tokOk(d, u)) throw 0;
    ws.uid = u.id;
  } catch { return ws.close(4001); }
  if (ws.readyState !== 1) return;
  if (!socks.has(ws.uid)) socks.set(ws.uid, new Set());
  socks.get(ws.uid).add(ws);
  const now = Date.now(), rd = R;
  const snap = rd && { state: rd.state, id: rd.id, hash: rd.hash, left: Math.max(0, rd.endsAt - now), bd: S.bettingMs, growth: rd.growth,
    elapsed: rd.startAt ? now - rd.startAt : 0, minBet: S.minBet, maxBet: S.maxBet, x: rd.state === "crashed" ? rd.crash : 1 };
  // send this player's open bets so a page refresh keeps the cash-out buttons
  const bets = rd ? [...rd.bets.values()].filter(b => b.uid === ws.uid && !b.done).map(b => ({ id: b.id, slot: b.slot, amt: fmt(b.amt) })) : [];
  try { sendTo(ws, { t: "hello", snap, bal: await balOf(ws.uid), bets }); } catch (e) { console.error(e.message); }
  ws.hits = 0;
  const iv = setInterval(() => { ws.hits = 0; }, 1000);
  ws.on("message", raw => {
    if (++ws.hits > 10) return; // flood protection
    let m; try { m = JSON.parse(raw); } catch { return; }
    if (m.t === "bet") {
      serial(() => placeBet(ws, m)).then(err => { if (err) sendTo(ws, { t: "err", msg: err }); })
        .catch(e => { console.error(e.message); sendTo(ws, { t: "err", msg: "Server error. Try again." }); });
    } else if (m.t === "cashout") {
      const err = cashout(ws, Number(m.id));
      if (err) sendTo(ws, { t: "err", msg: err });
    }
  });
  ws.on("close", () => { clearInterval(iv); socks.get(ws.uid)?.delete(ws); });
});

/* ---------- start ---------- */
(async () => {
  // 1) Postgres connection (needed for money transactions)
  try { await pool.query("SELECT 1"); console.log("Supabase Postgres connected"); }
  catch (e) {
    const why = e.message || e.code || (e.errors && e.errors.map(x => `${x.code} ${x.address}:${x.port}`).join(", ")) || String(e);
    console.error("Cannot connect to the Supabase database:", why);
    console.error("Check SUPABASE_URL and SUPABASE_DB_PASSWORD in .env. If it times out, set SUPABASE_POOLER_HOST (Connect > Session pooler) because the direct host needs IPv6.");
    process.exit(1);
  }
  // 2) Supabase URL + service key check over the REST API (warning only)
  try {
    const { error } = await supabase.from("settings").select("k").limit(1);
    if (error) console.warn("Supabase REST check:", error.message, "(run supabase_schema.sql if tables are missing)");
    else console.log("Supabase URL + service key OK");
  } catch (e) { console.warn("Supabase REST check failed:", e.message); }

  await refreshS(); S = getS();

  // One-time update: remove the new-player bet limit, raise the bet limit, set the new Telegram links.
  // It runs only once (a marker row is saved), so links and limits that admins change later are never overwritten.
  if (!(await one("SELECT 1 FROM settings WHERE k='migr_v2'"))) {
    const put = (k, v) => run("INSERT INTO settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", [k, JSON.stringify(v)]);
    await put("newPlayerDays", 0);
    await put("maxBet", 100000);
    await put("maxWin", 1000000);
    await put("tgSupport", "ELVORA_ZENIX");
    await put("tgChannel", "https://t.me/trademarketg308");
    await put("migr_v2", true);
    await refreshS(); S = getS();
    console.log("Settings updated: new-player bet limit removed, Telegram links changed.");
  }

  // If the server stopped mid-round, refund every bet that was never settled.
  await tx(async c => {
    for (const b of await q("SELECT * FROM bets WHERE status='active' FOR UPDATE", [], c)) {
      await run("UPDATE bets SET status='refunded' WHERE id=?", [b.id], c);
      await move(c, b.uid, b.amt, "refund", `round ${b.rid} interrupted`);
      await run("UPDATE rounds SET turnover=turnover-?, bets=bets-1 WHERE id=?", [b.amt, b.rid], c);
    }
  });
  const AU = process.env.ADMIN_USER, AP = process.env.ADMIN_PASSWORD;
  if (AU && AP && AP.length >= 8 && !(await one("SELECT 1 FROM users WHERE username=?", [AU])))
    await run("INSERT INTO users(username,pass,role,created) VALUES(?,?,'admin',?)", [AU, bcrypt.hashSync(AP, 12), Date.now()]);
  setInterval(() => refreshS().then(s => { S = s; }).catch(() => {}), 5000).unref();
  const PORT = Number(process.env.PORT || 4000);
  server.listen(PORT, () => { console.log(`Sky Crash on http://localhost:${PORT}`); startBetting(); });
})().catch(e => { console.error("Startup failed:", e.message); process.exit(1); });
process.on("unhandledRejection", e => console.error("unhandled:", e));
