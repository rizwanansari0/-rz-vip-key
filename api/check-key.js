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

module.exports = async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");

  if (req.method === "OPTIONS") return res.status(200).end();
  if (req.method !== "POST") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  const { key = "", deviceId = "" } = req.body || {};
  const cleanKey = String(key).trim().toUpperCase();
  const cleanDevice = String(deviceId).trim().slice(0, 128);

  if (!cleanKey || !cleanDevice) {
    return res.status(400).json({ ok: false, error: "Key and deviceId are required." });
  }

  const banUrl = firebaseUrl(`bannedDevices/${encodeURIComponent(safeDbKey(cleanDevice))}`);
  const dbUrl = firebaseUrl(`keys/${encodeURIComponent(cleanKey)}`);
  if (!dbUrl) {
    return res.status(503).json({
      ok: false,
      error: "FIREBASE_DB_URL is not configured in Vercel Environment Variables."
    });
  }

  try {
    // 1. Check Global Device Ban List first
    if (banUrl) {
      const banRes = await fetch(banUrl);
      if (banRes.ok) {
        const banRecord = await banRes.json();
        if (banRecord && banRecord.banned) {
          return res.status(403).json({
            ok: false,
            error: "This device has been banned by the Admin."
          });
        }
      }
    }

    // 2. Check key exists
    const getRes = await fetch(dbUrl);
    if (!getRes.ok) {
      return res.status(502).json({ ok: false, error: "Database read failed." });
    }
    const record = await getRes.json();

    if (!record || !record.key) {
      return res.status(404).json({ ok: false, error: "Invalid key! Generate a real key from the website." });
    }

    if (Date.now() > Number(record.expiresAt)) {
      return res.status(403).json({ ok: false, error: "Key expired! Please generate a new key." });
    }

    const mode = record.deviceMode || "single";

    // Unlimited devices mode
    if (mode === "unlimited") {
      return res.status(200).json({
        ok: true,
        valid: true,
        deviceMode: "unlimited",
        key: cleanKey,
        expiresAt: record.expiresAt,
        validDays: record.validDays || null,
        validHours: record.validHours || null
      });
    }

    // Single device mode (1 Key = 1 Device lock)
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
        deviceMode: "single",
        key: cleanKey,
        expiresAt: record.expiresAt,
        validDays: record.validDays || null,
        validHours: record.validHours || null
      });
    }

    if (record.deviceId === cleanDevice) {
      return res.status(200).json({
        ok: true,
        valid: true,
        boundNow: false,
        deviceMode: "single",
        key: cleanKey,
        expiresAt: record.expiresAt,
        validDays: record.validDays || null,
        validHours: record.validHours || null
      });
    }

    return res.status(403).json({
      ok: false,
      error: "This key is already locked to another device!"
    });
  } catch {
    return res.status(500).json({ ok: false, error: "Verification server error." });
  }
};
