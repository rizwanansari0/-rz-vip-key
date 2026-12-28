const crypto = require("crypto");

function randomBlock(len) {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.randomBytes(len);
  let out = "";
  for (let i = 0; i < len; i++) {
    out += chars[bytes[i] % chars.length];
  }
  return out;
}

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  const { prefix = "RZ", validHours = 12, mode = "random", fixedKey = "" } = req.body || {};
  const hrs = Math.min(720, Math.max(1, parseInt(validHours, 10) || 12));
  const expiresAt = Date.now() + hrs * 3600000;

  let key;
  if (mode === "fixed" && fixedKey.trim()) {
    key = fixedKey.trim().toUpperCase();
  } else {
    const cleanPrefix = String(prefix).toUpperCase().replace(/[^A-Z0-9]/g, "").slice(0, 8) || "RZ";
    key = `${cleanPrefix}-${randomBlock(4)}-${randomBlock(4)}`;
  }

  const secret = process.env.KEY_SECRET || "change-this-secret-in-vercel";
  const signature = crypto
    .createHmac("sha256", secret)
    .update(`${key}:${expiresAt}`)
    .digest("hex")
    .slice(0, 16);

  return res.status(200).json({ ok: true, key, expiresAt, validHours: hrs, signature });
};
