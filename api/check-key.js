function firebaseUrl(path) {
  const base = (process.env.FIREBASE_DB_URL || "").trim().replace(/\/+$/, "");
  if (!base) return "";
  const auth = (process.env.FIREBASE_DB_SECRET || "").trim();
  const suffix = auth ? `?auth=${encodeURIComponent(auth)}` : "";
  return `${base}/${path}.json${suffix}`;
}

module.exports = async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") {
    return res.status(200).end();
  }
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  const { key = "", deviceId = "" } = req.body || {};
  const cleanKey = String(key).trim().toUpperCase();
  const cleanDevice = String(deviceId).trim().slice(0, 128);

  if (!cleanKey || !cleanDevice) {
    return res.status(400).json({ ok: false, error: "Key and deviceId are required." });
  }

  const dbUrl = firebaseUrl(`keys/${encodeURIComponent(cleanKey)}`);
  if (!dbUrl) {
    return res.status(503).json({
      ok: false,
      error: "FIREBASE_DB_URL is not configured in Vercel Environment Variables."
    });
  }

  try {
    const getRes = await fetch(dbUrl);
    if (!getRes.ok) {
      return res.status(502).json({ ok: false, error: "Database read failed." });
    }
    const record = await getRes.json();

    if (!record || !record.key) {
      return res.status(404).json({ ok: false, error: "Invalid key! Generate a real key from the website." });
    }

    if (Date.now() > Number(record.expiresAt)) {
      return res.status(403).json({ ok: false, error: "Key expired! Please generate a new 12-hour key." });
    }

    // First device activates & locks the key to this deviceId!
    if (!record.deviceId) {
      const patchRes = await fetch(dbUrl, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          deviceId: cleanDevice,
          activatedAt: Date.now()
        })
      });
      if (!patchRes.ok) {
        return res.status(502).json({ ok: false, error: "Could not lock key to device." });
      }
      return res.status(200).json({
        ok: true,
        valid: true,
        boundNow: true,
        key: cleanKey,
        expiresAt: record.expiresAt,
        validHours: record.validHours || 12
      });
    }

    // Same device returning -> allow!
    if (record.deviceId === cleanDevice) {
      return res.status(200).json({
        ok: true,
        valid: true,
        boundNow: false,
        key: cleanKey,
        expiresAt: record.expiresAt,
        validHours: record.validHours || 12
      });
    }

    // Different device -> BLOCK!
    return res.status(403).json({
      ok: false,
      error: "This key is already locked to another device!"
    });
  } catch (err) {
    return res.status(500).json({ ok: false, error: "Verification server error." });
  }
};
