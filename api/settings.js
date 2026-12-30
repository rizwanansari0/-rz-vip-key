const crypto = require("crypto");

function firebaseUrl(path) {
  const base = (process.env.FIREBASE_DB_URL || "").trim().replace(/\/+$/, "");
  if (!base) return "";
  const auth = (process.env.FIREBASE_DB_SECRET || "").trim();
  const suffix = auth ? `?auth=${encodeURIComponent(auth)}` : "";
  return `${base}/${path}.json${suffix}`;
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
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

  if (req.method === "OPTIONS") return res.status(200).end();

  const url = firebaseUrl("settings");
  if (!url) {
    return res.status(200).json({
      ok: true,
      settings: {
        maintenance: false,
        maintenanceMessage: "Server Under Maintenance — Update Coming Soon!",
        announcementText: ""
      }
    });
  }

  try {
    if (req.method === "GET") {
      const r = await fetch(url);
      const data = await r.json();
      return res.status(200).json({
        ok: true,
        settings: {
          maintenance: Boolean(data && data.maintenance),
          maintenanceMessage: (data && data.maintenanceMessage) || "Server Under Maintenance — Update Coming Soon!",
          announcementText: (data && data.announcementText) || ""
        }
      });
    }

    if (req.method === "POST") {
      const hasServerAuth = Boolean(process.env.ADMIN_USER && process.env.ADMIN_PASS);
      if (hasServerAuth && !verifyAdminToken(req)) {
        return res.status(401).json({ ok: false, error: "Unauthorized. Please log in again." });
      }
      const { maintenance = false, maintenanceMessage = "", announcementText = "" } = req.body || {};
      const payload = {
        maintenance: Boolean(maintenance),
        maintenanceMessage: String(maintenanceMessage || "Server Under Maintenance — Update Coming Soon!").slice(0, 300),
        announcementText: String(announcementText || "").slice(0, 500),
        updatedAt: Date.now()
      };
      const r = await fetch(url, {
        method: "PUT",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
      });
      if (!r.ok) {
        return res.status(502).json({ ok: false, error: "Could not save settings to Firebase." });
      }
      return res.status(200).json({ ok: true, settings: payload });
    }

    return res.status(405).json({ ok: false, error: "Method not allowed" });
  } catch {
    return res.status(500).json({ ok: false, error: "Settings server error." });
  }
};
