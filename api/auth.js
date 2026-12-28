const crypto = require("crypto");

module.exports = async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  const adminUser = process.env.ADMIN_USER || "";
  const adminPass = process.env.ADMIN_PASS || "";
  const secret = process.env.KEY_SECRET || "change-this-secret-in-vercel";

  if (!adminUser || !adminPass) {
    return res.status(503).json({
      ok: false,
      error: "Set ADMIN_USER and ADMIN_PASS in Vercel Environment Variables."
    });
  }

  const { username = "", password = "" } = req.body || {};
  const userMatch = crypto.timingSafeEqual(
    Buffer.from(String(username).padEnd(64)),
    Buffer.from(String(adminUser).padEnd(64))
  );
  const passMatch = crypto.timingSafeEqual(
    Buffer.from(String(password).padEnd(64)),
    Buffer.from(String(adminPass).padEnd(64))
  );

  if (!userMatch || !passMatch) {
    return res.status(401).json({ ok: false, error: "Invalid credentials" });
  }

  const payload = `${adminUser}:${Date.now() + 3600000}`;
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex");
  const token = Buffer.from(`${payload}:${sig}`).toString("base64url");

  return res.status(200).json({ ok: true, token });
};
