const crypto = require("crypto");

function firebaseUrl(path) {
  const base = (process.env.FIREBASE_DB_URL || "").trim().replace(/\/+$/, "");
  if (!base) return "";
  const auth = (process.env.FIREBASE_DB_SECRET || "").trim();
  const suffix = auth ? `?auth=${encodeURIComponent(auth)}` : "";
  return `${base}/${path}.json${suffix}`;
}

function safeDbKey(str) {
  return String(str).replace(/[.#$\[\]\/]/g, "_").slice(0, 128);
}

function randomBlock(len) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) {
    out += chars[bytes[i] % chars.length];
  }
  return out;
}

function verifyAdminToken(req) {
  const authHeader = req.headers.authorization || "";
  const token = authHeader.startsWith("Bearer ") ? authHeader.slice(7).trim() : "";
  const secret = process.env.KEY_SECRET || "change-this-secret-in-vercel";
  if (!token) return false;
  try {
    const decoded = Buffer.from(token, "base64url").toString("utf8");
    const parts = decoded.split(":");
    if (parts.length !== 3) return false;
    const [user, expStr, sig] = parts;
    const exp = parseInt(expStr, 10);
    if (!user || isNaN(exp) || Date.now() > exp) return false;
    const expected = crypto.createHmac("sha256", secret).update(`${user}:${expStr}`).digest("hex");
    return sig === expected;
  } catch {
    return false;
  }
}

module.exports = async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") return res.status(200).end();

  const hasServerAuth = Boolean(process.env.ADMIN_USER && process.env.ADMIN_PASS);
  if (hasServerAuth && !verifyAdminToken(req)) {
    return res.status(401).json({ ok: false, error: "Unauthorized. Please log in again." });
  }

  const rootUrl = firebaseUrl("keys");
  const bansUrl = firebaseUrl("bannedDevices");
  if (!rootUrl) {
    return res.status(503).json({
      ok: false,
      error: "FIREBASE_DB_URL is not configured in Vercel Environment Variables."
    });
  }

  try {
    // GET -> Live stats + all keys + banned devices
    if (req.method === "GET") {
      const [keysRes, bansRes] = await Promise.all([fetch(rootUrl), fetch(bansUrl)]);
      const data = await keysRes.json();
      const bansData = await bansRes.json();
      const now = Date.now();
      let total = 0, active = 0, expired = 0;
      const keys = [];
      const bannedDevices = [];

      if (data && typeof data === "object") {
        for (const [k, info] of Object.entries(data)) {
          if (!info || typeof info !== "object") continue;
          total++;
          const isExpired = info.expiresAt && now > Number(info.expiresAt);
          if (isExpired) expired++;
          else active++;
          keys.push({
            key: info.key || k,
            createdAt: info.createdAt || 0,
            expiresAt: info.expiresAt || 0,
            validDays: info.validDays || null,
            validHours: info.validHours || null,
            deviceMode: info.deviceMode || "single",
            deviceId: info.deviceId || null,
            source: info.source || "vplink",
            isExpired: Boolean(isExpired)
          });
        }
      }

      if (bansData && typeof bansData === "object") {
        for (const [bk, info] of Object.entries(bansData)) {
          if (!info || !info.banned) continue;
          bannedDevices.push({
            id: info.deviceId || bk,
            reason: info.reason || "Blocked by Admin",
            bannedAt: info.bannedAt || 0
          });
        }
      }

      keys.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
      bannedDevices.sort((a, b) => (b.bannedAt || 0) - (a.bannedAt || 0));
      return res.status(200).json({ ok: true, stats: { total, active, expired }, keys, bannedDevices });
    }

    // POST -> Create direct key OR Ban a device
    if (req.method === "POST") {
      const body = req.body || {};

      if (body.action === "ban") {
        const rawDevice = String(body.deviceId || "").trim().slice(0, 128);
        if (!rawDevice) return res.status(400).json({ ok: false, error: "Device ID is required." });
        const reason = String(body.reason || "Blocked by Admin").slice(0, 140);
        const banTarget = firebaseUrl(`bannedDevices/${encodeURIComponent(safeDbKey(rawDevice))}`);
        const r = await fetch(banTarget, {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ deviceId: rawDevice, reason, banned: true, bannedAt: Date.now() })
        });
        if (!r.ok) return res.status(502).json({ ok: false, error: "Could not ban device." });
        return res.status(200).json({ ok: true, banned: rawDevice });
      }

      const { days = 1, deviceMode = "single", customKey = "" } = body;
      const numDays = Math.min(3650, Math.max(0.5, parseFloat(days) || 1));
      const mode = deviceMode === "unlimited" ? "unlimited" : "single";
      let key = String(customKey || "").trim().toUpperCase().replace(/[^A-Z0-9-]/g, "");
      if (!key) key = `RZ-${randomBlock(4)}-${randomBlock(4)}`;

      const now = Date.now();
      const expiresAt = now + Math.round(numDays * 24 * 60 * 60 * 1000);
      const record = {
        key,
        createdAt: now,
        expiresAt,
        validDays: numDays,
        validHours: Math.round(numDays * 24),
        deviceMode: mode,
        deviceId: null,
        source: "admin"
      };

      const putUrl = firebaseUrl(`keys/${encodeURIComponent(key)}`);
      const r = await fetch(putUrl, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(record)
      });
      if (!r.ok) return res.status(502).json({ ok: false, error: "Could not save key to Firebase." });
      return res.status(200).json({ ok: true, key, record });
    }

    // PATCH -> Reset locked deviceId for a key
    if (req.method === "PATCH") {
      const { key = "" } = req.body || {};
      const cleanKey = String(key).trim().toUpperCase();
      if (!cleanKey) return res.status(400).json({ ok: false, error: "Key is required." });

      const patchUrl = firebaseUrl(`keys/${encodeURIComponent(cleanKey)}`);
      const r = await fetch(patchUrl, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ deviceId: null })
      });
      if (!r.ok) return res.status(502).json({ ok: false, error: "Could not reset device." });
      return res.status(200).json({ ok: true, key: cleanKey });
    }

    // DELETE -> Delete single key, OR Delete ALL Expired Keys, OR Unban device
    if (req.method === "DELETE") {
      const body = req.body || {};

      if (body.action === "unban") {
        const rawDevice = String(body.deviceId || "").trim().slice(0, 128);
        if (!rawDevice) return res.status(400).json({ ok: false, error: "Device ID is required." });
        const unbanUrl = firebaseUrl(`bannedDevices/${encodeURIComponent(safeDbKey(rawDevice))}`);
        const r = await fetch(unbanUrl, { method: "DELETE" });
        if (!r.ok) return res.status(502).json({ ok: false, error: "Could not unban device." });
        return res.status(200).json({ ok: true, unbanned: rawDevice });
      }

      if (body.mode === "expired") {
        const r = await fetch(rootUrl);
        const data = await r.json();
        const now = Date.now();
        let removed = 0;
        if (data && typeof data === "object") {
          const tasks = [];
          for (const [k, info] of Object.entries(data)) {
            if (info && info.expiresAt && now > Number(info.expiresAt)) {
              removed++;
              tasks.push(fetch(firebaseUrl(`keys/${encodeURIComponent(k)}`), { method: "DELETE" }));
            }
          }
          await Promise.all(tasks);
        }
        return res.status(200).json({ ok: true, removed });
      }

      const key = body.key || (req.query && req.query.key) || "";
      const cleanKey = String(key).trim().toUpperCase();
      if (!cleanKey) return res.status(400).json({ ok: false, error: "Key is required." });

      const delUrl = firebaseUrl(`keys/${encodeURIComponent(cleanKey)}`);
      const r = await fetch(delUrl, { method: "DELETE" });
      if (!r.ok) return res.status(502).json({ ok: false, error: "Could not delete key." });
      return res.status(200).json({ ok: true, deleted: cleanKey });
    }

    return res.status(405).json({ ok: false, error: "Method not allowed" });
  } catch {
    return res.status(500).json({ ok: false, error: "Admin keys server error." });
  }
};
