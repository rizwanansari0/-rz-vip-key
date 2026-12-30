const crypto = require("crypto");

function firebaseUrl(path) {
  const base = (process.env.FIREBASE_DB_URL || "").trim().replace(/\/+$/, "");
  if (!base) return "";
  const auth = (process.env.FIREBASE_DB_SECRET || "").trim();
  const suffix = auth ? `?auth=${encodeURIComponent(auth)}` : "";
  return `${base}/${path}.json${suffix}`;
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

  // Require valid admin session token if ADMIN_USER/ADMIN_PASS are configured
  const hasServerAuth = Boolean(process.env.ADMIN_USER && process.env.ADMIN_PASS);
  if (hasServerAuth && !verifyAdminToken(req)) {
    return res.status(401).json({ ok: false, error: "Unauthorized. Please log in again." });
  }

  const rootUrl = firebaseUrl("keys");
  if (!rootUrl) {
    return res.status(503).json({
      ok: false,
      error: "FIREBASE_DB_URL is not configured in Vercel Environment Variables."
    });
  }

  try {
    // GET -> Live stats + all keys list
    if (req.method === "GET") {
      const r = await fetch(rootUrl);
      const data = await r.json();
      const now = Date.now();
      let total = 0, active = 0, expired = 0;
      const keys = [];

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

      keys.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
      return res.status(200).json({ ok: true, stats: { total, active, expired }, keys });
    }

    // POST -> Admin Direct Key Generator (No vplink.in needed!)
    if (req.method === "POST") {
      const { days = 1, deviceMode = "single", customKey = "" } = req.body || {};
      const numDays = Math.min(3650, Math.max(0.5, parseFloat(days) || 1));
      const mode = deviceMode === "unlimited" ? "unlimited" : "single";

      let key = String(customKey || "").trim().toUpperCase().replace(/[^A-Z0-9-]/g, "");
      if (!key) {
        key = `RZ-${randomBlock(4)}-${randomBlock(4)}`;
      }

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
      if (!r.ok) {
        return res.status(502).json({ ok: false, error: "Could not save key to Firebase." });
      }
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
      if (!r.ok) {
        return res.status(502).json({ ok: false, error: "Could not reset device." });
      }
      return res.status(200).json({ ok: true, key: cleanKey });
    }

    // DELETE -> Delete key
    if (req.method === "DELETE") {
      const key = (req.body && req.body.key) || (req.query && req.query.key) || "";
      const cleanKey = String(key).trim().toUpperCase();
      if (!cleanKey) return res.status(400).json({ ok: false, error: "Key is required." });

      const delUrl = firebaseUrl(`keys/${encodeURIComponent(cleanKey)}`);
      const r = await fetch(delUrl, { method: "DELETE" });
      if (!r.ok) {
        return res.status(502).json({ ok: false, error: "Could not delete key." });
      }
      return res.status(200).json({ ok: true, deleted: cleanKey });
    }

    return res.status(405).json({ ok: false, error: "Method not allowed" });
  } catch (err) {
    return res.status(500).json({ ok: false, error: "Admin keys server error." });
  }
};
