const crypto = require("crypto");

module.exports = async function handler(req, res) {
  if (req.method !== "POST" && req.method !== "GET") {
    return res.status(405).json({ ok: false, error: "Method not allowed" });
  }

  const secret = process.env.KEY_SECRET || "rz-default-secret-change-in-vercel";
  const apiKey = process.env.VPLINK_API_KEY || "";
  const fallbackUrl = process.env.VPLINK_FALLBACK_URL || "https://vplink.in/Z6pzuM";

  const host = req.headers["x-forwarded-host"] || req.headers.host || "rzshadowkey.vercel.app";
  const proto = req.headers["x-forwarded-proto"] || "https";
  const origin = `${proto}://${host}`;

  // Generate unique one-time nonce + timestamp (valid for 15 minutes)
  const nonce = crypto.randomBytes(12).toString("hex");
  const startedAt = Date.now();
  const payload = `${nonce}.${startedAt}`;
  const sig = crypto.createHmac("sha256", secret).update(payload).digest("hex").slice(0, 24);
  const token = `${payload}.${sig}`;

  // Bind this one-time nonce to the user's browser via HttpOnly cookie
  res.setHeader(
    "Set-Cookie",
    `rz_gate=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Secure; Max-Age=900`
  );

  // Destination URL containing the one-time token
  const destUrl = `${origin}/?t=${encodeURIComponent(token)}`;

  // If VPLINK_API_KEY is not configured yet, safely fall back to the static vplink.in URL
  if (!apiKey) {
    return res.status(200).json({ ok: true, shortUrl: fallbackUrl, mode: "fallback" });
  }

  try {
    const apiEndpoint = `https://vplink.in/api?api=${encodeURIComponent(apiKey)}&url=${encodeURIComponent(destUrl)}&format=json`;
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 6000);
    const response = await fetch(apiEndpoint, { signal: controller.signal });
    clearTimeout(timeout);

    const raw = await response.text();
    let shortUrl = "";

    try {
      const json = JSON.parse(raw);
      if (json && json.shortenedUrl) {
        shortUrl = json.shortenedUrl;
      }
    } catch {
      const trimmed = raw.trim();
      if (trimmed.startsWith("http")) shortUrl = trimmed;
    }

    if (shortUrl && shortUrl.startsWith("http")) {
      return res.status(200).json({ ok: true, shortUrl, mode: "api" });
    }
  } catch (err) {
    // Silent fallback below so site never goes down
  }

  return res.status(200).json({ ok: true, shortUrl: fallbackUrl, mode: "fallback" });
};
