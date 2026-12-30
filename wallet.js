// wallet.js - wallet (deposit/withdraw), payments review, agents. Same Supabase database as server.js.  /*PROTECTION-V1*/
// Roles: player | agent | admin
//  - player: deposit (send bank transfer, submit transaction ID), withdraw above the minimum
//  - agent : sees ONLY own players (those who registered with the agent's code), can review their
//            payments only if admin sets an approval limit > 0, earns a commission. No settings, no credit edits.
//  - admin : everything (settings, agents, all payments, all players, ledger, audit)
// The tables are created by the Supabase SQL (supabase_schema.sql), not here.
import crypto from "crypto";

export function mountWallet({ app, q, run, one, tx, auth, move, toC, fmt, audit, getS, bcrypt, onDeposit, A, errMsg }) {
  const bad = (res, m, code = 400) => res.status(code).json({ error: errMsg(m) });
  const need = (...roles) => [auth(), (req, res, next) =>
    roles.includes(req.u.role) ? next() : res.status(403).json({ error: "Not allowed" })];
  const METHODS = ["CBE", "BOA"];
  const isDup = e => e && e.code === "23505";

  /* ================= PLAYER WALLET ================= */
  app.get("/api/wallet/info", ...need("player"), (req, res) => {
    const s = getS();
    res.json({
      balance: fmt(req.u.bal),
      accounts: { CBE: { number: s.cbeAccount, name: s.accName }, BOA: { number: s.boaAccount, name: s.accName } },
      minDeposit: s.minDeposit, minWithdraw: s.minWithdraw, maxWithdraw: s.maxWithdraw,
    });
  });

  app.get("/api/wallet/history", ...need("player"), A(async (req, res) =>
    res.json(await q("SELECT id,type,method,amt/100.0 AS amt,ref,account,status,note,t FROM payments WHERE uid=? ORDER BY id DESC LIMIT 50", [req.u.id]))));

  app.post("/api/wallet/deposit", ...need("player"), A(async (req, res) => {
    const s = getS(), method = String(req.body.method), c = toC(req.body.amount);
    const ref = String(req.body.ref || "").trim().toUpperCase();
    if (!METHODS.includes(method)) return bad(res, "Choose CBE or BOA");
    if (!(c >= toC(s.minDeposit) && c <= toC(1e7))) return bad(res, `Minimum deposit is ${s.minDeposit} ETB`);
    if (!/^[A-Z0-9]{6,40}$/.test(ref)) return bad(res, "Enter the transaction ID from your bank receipt (letters and numbers only)");
    const n = (await one("SELECT COUNT(*) n FROM payments WHERE uid=? AND type='deposit' AND status='pending'", [req.u.id])).n;
    if (n >= 5) return bad(res, "You have 5 deposits waiting for approval. Wait for them to be reviewed.");
    try {
      await run("INSERT INTO payments(uid,type,method,amt,ref,t) VALUES(?,?,?,?,?,?)", [req.u.id, "deposit", method, c, ref, Date.now()]);
      res.json({ ok: true });
    } catch (e) {
      if (isDup(e)) return bad(res, "This transaction ID was already submitted", 409);
      throw e;
    }
  }));

  app.post("/api/wallet/withdraw", ...need("player"), A(async (req, res) => {
    const s = getS(), method = String(req.body.method), c = toC(req.body.amount);
    const account = String(req.body.account || "").replace(/\s/g, "");
    if (!METHODS.includes(method)) return bad(res, "Choose CBE or BOA");
    if (!/^\d{6,20}$/.test(account)) return bad(res, "Enter your account number (digits only)");
    if (!(c >= toC(s.minWithdraw))) return bad(res, `Minimum withdrawal is ${s.minWithdraw} ETB`);
    if (c > toC(s.maxWithdraw)) return bad(res, `Maximum withdrawal is ${s.maxWithdraw} ETB`);
    if (s.newPlayerDays > 0 && Date.now() - (req.u.created || 0) < s.newPlayerDays * 864e5 && c > toC(s.newMaxWithdraw))
      return bad(res, `New accounts can withdraw up to ${s.newMaxWithdraw} ETB per request for their first ${s.newPlayerDays} days`);
    try {
      const bal = await tx(async cl => {
        await q("SELECT id FROM users WHERE id=? FOR UPDATE", [req.u.id], cl); // one withdrawal at a time per player
        if ((await one("SELECT COUNT(*) n FROM payments WHERE uid=? AND type='withdraw' AND status='pending'", [req.u.id], cl)).n >= 3)
          throw "You already have 3 withdrawals waiting";
        // anti-abuse: you must play through what you deposited before cashing out
        const wag = (await one("SELECT COALESCE(SUM(amt),0) s FROM bets WHERE uid=?", [req.u.id], cl)).s;
        const dep = (await one("SELECT COALESCE(SUM(amt),0) s FROM payments WHERE uid=? AND type='deposit' AND status='approved'", [req.u.id], cl)).s;
        if (wag < dep) throw `Bet at least ${fmt(dep)} ETB in total (your deposits) before withdrawing. You have bet ${fmt(wag)}.`;
        const b = await move(cl, req.u.id, -c, "withdraw", `hold ${method} ${account}`); // credits are held until reviewed
        await run("INSERT INTO payments(uid,type,method,amt,account,t) VALUES(?,?,?,?,?,?)", [req.u.id, "withdraw", method, c, account, Date.now()], cl);
        return b;
      });
      res.json({ balance: fmt(bal) });
    } catch (e) { bad(res, e); }
  }));

  app.post("/api/wallet/withdraw/:id/cancel", ...need("player"), A(async (req, res) => {
    try {
      await tx(async cl => {
        const p = await one("SELECT * FROM payments WHERE id=? AND uid=? AND type='withdraw' FOR UPDATE", [+req.params.id, req.u.id], cl);
        if (!p || p.status !== "pending") throw "Cannot cancel this withdrawal";
        await run("UPDATE payments SET status='rejected',handled_by=?,note='Cancelled by player',t2=? WHERE id=?", [req.u.username, Date.now(), p.id], cl);
        await move(cl, p.uid, p.amt, "refund", "Withdrawal cancelled");
      });
      res.json({ ok: true });
    } catch (e) { bad(res, e); }
  }));

  /* ================= STAFF (admin + agent) ================= */
  const scope = u => u.role === "admin" ? { sql: "1=1", args: [] } : { sql: "u.agent_id=?", args: [u.id] };

  app.get("/api/staff/payments", ...need("admin", "agent"), A(async (req, res) => {
    const sc = scope(req.u), st = req.query.status === "all" ? "all" : "pending";
    const ty = ["deposit", "withdraw"].includes(req.query.type) ? req.query.type : "all";
    res.json(await q(`SELECT pay.id,u.username,a.username AS agent,pay.type,pay.method,pay.amt/100.0 AS amt,pay.ref,pay.account,
      pay.status,pay.handled_by,pay.note,pay.t FROM payments pay JOIN users u ON u.id=pay.uid LEFT JOIN users a ON a.id=u.agent_id
      WHERE ${sc.sql} AND (?::text='all' OR pay.status=?) AND (?::text='all' OR pay.type=?) ORDER BY pay.id DESC LIMIT 200`, [...sc.args, st, st, ty, ty]));
  }));

  app.post("/api/staff/payments/:id", ...need("admin", "agent"), A(async (req, res) => {
    const action = req.body.action, note = String(req.body.note || "").slice(0, 200);
    if (!["approve", "reject"].includes(action)) return bad(res, "Invalid action");
    try {
      await tx(async cl => {
        const p = await one("SELECT pay.*,u.agent_id FROM payments pay JOIN users u ON u.id=pay.uid WHERE pay.id=? FOR UPDATE OF pay", [+req.params.id], cl);
        if (!p) throw "Payment not found";
        if (req.u.role === "agent") {
          if (p.agent_id !== req.u.id) throw "This is not your player";
          if (p.amt > toC(getS().agentMaxApprove) || getS().agentMaxApprove <= 0) throw "This payment is above your limit. Ask an admin.";
        }
        if (p.status !== "pending") throw "Already handled";
        await run("UPDATE payments SET status=?,handled_by=?,note=?,t2=? WHERE id=?",
          [action === "approve" ? "approved" : "rejected", req.u.username, note, Date.now(), p.id], cl);
        if (p.type === "deposit" && action === "approve") {
          await move(cl, p.uid, p.amt, "deposit", `${p.method} ${p.ref}`);
          if (onDeposit) await onDeposit(cl, p.uid); // referral: the friend now counts for the inviter
        }
        if (p.type === "withdraw" && action === "reject") await move(cl, p.uid, p.amt, "refund", "Withdrawal rejected");
        // approved withdrawal: credits were already held; staff sends the money by bank transfer
        await audit(req.u.username, "PAYMENT_" + action.toUpperCase(), { id: p.id, type: p.type, method: p.method, amount: fmt(p.amt), uid: p.uid, note }, cl);
      });
      res.json({ ok: true });
    } catch (e) { bad(res, e); }
  }));

  app.get("/api/staff/players", ...need("admin", "agent"), A(async (req, res) => {
    const sc = scope(req.u);
    res.json(await q(`SELECT u.id,u.username,u.status,u.bal/100.0 AS bal,a.username AS agent,iv.username AS inviter,u.created,
      (SELECT COALESCE(SUM(amt),0)/100.0 FROM payments WHERE uid=u.id AND type='deposit' AND status='approved') AS deposits,
      (SELECT COALESCE(SUM(amt),0)/100.0 FROM payments WHERE uid=u.id AND type='withdraw' AND status='approved') AS withdrawals,
      (SELECT COALESCE(SUM(amt),0)/100.0 FROM bets WHERE uid=u.id) AS wagered
      FROM users u LEFT JOIN users a ON a.id=u.agent_id LEFT JOIN users iv ON iv.id=u.invited_by WHERE u.role='player' AND ${sc.sql} ORDER BY u.id DESC LIMIT 300`, sc.args));
  }));

  /* ---- agent view of themselves ---- */
  const agentStats = async id => {
    const r = await one(`SELECT COUNT(DISTINCT u.id) AS players, COALESCE(SUM(b.amt-b.pay),0) AS net
      FROM users u LEFT JOIN bets b ON b.uid=u.id AND b.status NOT IN ('active','refunded') WHERE u.agent_id=?`, [id]);
    const a = await one("SELECT commission FROM users WHERE id=?", [id]);
    const net = fmt(r.net);
    return { players: r.players, net, earnings: +(Math.max(0, net) * (a.commission || 0) / 100).toFixed(2) };
  };
  app.get("/api/agent/me", ...need("agent"), A(async (req, res) =>
    res.json({ username: req.u.username, ref: req.u.ref_code, commission: req.u.commission, ...(await agentStats(req.u.id)) })));

  /* ================= ADMIN ONLY ================= */
  app.get("/api/admin/finance", ...need("admin"), A(async (req, res) => {
    const f = (type, st) => one("SELECT COUNT(*) n, COALESCE(SUM(amt),0)/100.0 s FROM payments WHERE type=? AND status=?", [type, st]);
    res.json({ depositsApproved: await f("deposit", "approved"), withdrawalsApproved: await f("withdraw", "approved"),
      depositsPending: await f("deposit", "pending"), withdrawalsPending: await f("withdraw", "pending") });
  }));

  app.get("/api/admin/agents", ...need("admin"), A(async (req, res) => {
    const rows = await q("SELECT id,username,status,ref_code,commission,created FROM users WHERE role='agent' ORDER BY id DESC");
    res.json(await Promise.all(rows.map(async a => ({ ...a, ...(await agentStats(a.id)) }))));
  }));

  app.post("/api/admin/agents", ...need("admin"), A(async (req, res) => {
    const { username = "", password = "" } = req.body, cm = Number(req.body.commission || 0);
    if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return bad(res, "Username: 3-20 letters, numbers or _");
    if (String(password).length < 8) return bad(res, "Password needs 8+ characters");
    if (!(cm >= 0 && cm <= 50)) return bad(res, "Commission must be between 0 and 50 percent");
    const hash = await bcrypt.hash(String(password), 10);
    let code = "";
    for (let i = 0; i < 20; i++) {
      const c = crypto.randomBytes(4).toString("hex").toUpperCase().slice(0, 6);
      if (!(await one("SELECT 1 FROM users WHERE ref_code=?", [c]))) { code = c; break; }
    }
    if (!code) throw new Error("Could not make an agent code");
    try {
      const r = await one("INSERT INTO users(username,pass,role,created,ref_code,commission) VALUES(?,?,'agent',?,?,?) RETURNING id", [username, hash, Date.now(), code, cm]);
      await audit(req.u.username, "AGENT_CREATE", { id: r.id, username, commission: cm });
      res.json({ id: r.id, ref: code });
    } catch (e) {
      if (isDup(e)) return bad(res, "Username already taken", 409);
      throw e;
    }
  }));

  app.post("/api/admin/agents/:id", ...need("admin"), A(async (req, res) => {
    const id = +req.params.id, a = await one("SELECT * FROM users WHERE id=? AND role='agent'", [id]);
    if (!a) return bad(res, "Agent not found", 404);
    const st = req.body.status ?? a.status, cm = req.body.commission === undefined ? a.commission : Number(req.body.commission);
    if (!["active", "banned"].includes(st)) return bad(res, "Invalid status");
    if (!(cm >= 0 && cm <= 50)) return bad(res, "Commission must be between 0 and 50 percent");
    await run("UPDATE users SET status=?, commission=? WHERE id=?", [st, cm, id]);
    await audit(req.u.username, "AGENT_UPDATE", { id, status: st, commission: cm });
    res.json({ ok: true });
  }));

  app.post("/api/admin/players/:id/agent", ...need("admin"), A(async (req, res) => {
    const id = +req.params.id, aid = req.body.agentId ? +req.body.agentId : null;
    if (aid && !(await one("SELECT 1 FROM users WHERE id=? AND role='agent'", [aid]))) return bad(res, "Agent not found", 404);
    const r = await run("UPDATE users SET agent_id=? WHERE id=? AND role='player'", [aid, id]);
    if (!r.rowCount) return bad(res, "Player not found", 404);
    await audit(req.u.username, "PLAYER_AGENT", { id, agentId: aid });
    res.json({ ok: true });
  }));
}