const crypto = require("crypto");

function parseCookies(cookieHeader) {
  const out = {};
  if (!cookieHeader) return out;
  cookieHeader.split(";").forEach(part => {
    const idx = part.indexOf("=");
    if (idx > -1) {
      const k = part.slice(0, idx).trim();
      const v = part.slice(idx + 1).trim();
      out[k] = decodeURIComponent(v);
    }
  });
  return out;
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

function firebaseUrl(path) {
  const base = (process.env.FIREBASE_DB_URL || "").trim().replace(/\/+$/, "");
  if (!base) return "";
  const auth = (process.env.FIREBASE_DB_SECRET || "").trim();
  const suffix = auth ? `?auth=${encodeURIComponent(auth)}` : "";
  return `${base}/${path}.json${suffix}`;
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  const secret = process.env.KEY_SECRET || "rz-default-secret-change-in-vercel";
  const minWaitSec = Math.max(0, parseInt(process.env.MIN_WAIT_SECONDS || "12", 10));
  const validHours = Math.min(720, Math.max(1, parseInt(process.env.KEY_VALID_HOURS || "12", 10)));
  const prefix = String(process.env.KEY_PREFIX || "RZ").toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8) || "RZ";

  const { token = "" } = req.body || {};
  const cookies = parseCookies(req.headers.cookie || "");
  const gateCookie = cookies.rz_gate || "";
  const clearCookie = "rz_gate=; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=0";

  if (!token || typeof token !== "string") {
    return res.status(403).json({ ok: false, error: "Missing verification token." });
  }

  if (!gateCookie || gateCookie !== token) {
    res.setHeader("Set-Cookie", clearCookie);
    return res.status(403).json({ ok: false, error: "Link expired or already used." });
  }

  const parts = token.split(".");
  if (parts.length !== 3) {
    res.setHeader("Set-Cookie", clearCookie);
    return res.status(403).json({ ok: false, error: "Invalid verification token." });
  }

  const [nonce, startedAtStr, sig] = parts;
  const startedAt = parseInt(startedAtStr, 10);
  if (!nonce || !startedAt || isNaN(startedAt)) {
    res.setHeader("Set-Cookie", clearCookie);
    return res.status(403).json({ ok: false, error: "Corrupted token." });
  }

  const expectedSig = crypto
    .createHmac("sha256", secret)
    .update(`${nonce}.${startedAtStr}`)
    .digest("hex")
    .slice(0, 24);

  if (sig !== expectedSig) {
    res.setHeader("Set-Cookie", clearCookie);
    return res.status(403).json({ ok: false, error: "Invalid token signature." });
  }

  const elapsed = Date.now() - startedAt;
  if (elapsed > 15 * 60 * 1000) {
    res.setHeader("Set-Cookie", clearCookie);
    return res.status(403).json({ ok: false, error: "Verification link expired. Please try again." });
  }
  if (elapsed < minWaitSec * 1000) {
    return res.status(403).json({ ok: false, error: "Please complete the verification step first." });
  }

  res.setHeader("Set-Cookie", clearCookie);

  const key = `${prefix}-${randomBlock(4)}-${randomBlock(4)}`;
  const createdAt = Date.now();
  const expiresAt = createdAt + validHours * 3600000;
  const keySig = crypto.createHmac("sha256", secret).update(`${key}:${expiresAt}`).digest("hex").slice(0, 16);

  // Save real key record to Firebase Realtime Database for 1 Key = 1 Device lock
  const dbUrl = firebaseUrl(`keys/${key}`);
  if (dbUrl) {
    try {
      await fetch(dbUrl, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          key,
          createdAt,
          expiresAt,
          validHours,
          deviceId: null,
          deviceMode: "single"
        })
      });
    } catch (err) {
      // Do not break key generation if DB is temporarily unreachable
    }
  }

  return res.status(200).json({ ok: true, key, expiresAt, validHours, signature: keySig });
};
