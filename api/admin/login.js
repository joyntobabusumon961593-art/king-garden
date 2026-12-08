const crypto = require("node:crypto");

function sign(value, secret) {
  return crypto.createHmac("sha256", secret).update(value).digest("base64url");
}
function safeEqual(a, b) {
  const x = Buffer.from(String(a || ""));
  const y = Buffer.from(String(b || ""));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
module.exports = async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  if (req.method !== "POST") return res.status(405).json({ error: "Method not allowed" });
  const { ADMIN_USERNAME, ADMIN_PASSWORD, ADMIN_SESSION_SECRET } = process.env;
  if (!ADMIN_USERNAME || !ADMIN_PASSWORD || !ADMIN_SESSION_SECRET) {
    return res.status(503).json({ error: "Admin login is not configured on the server." });
  }
  let body = req.body;
  if (typeof body === "string") { try { body = JSON.parse(body); } catch { body = {}; } }
  const username = String(body?.username || "");
  const password = String(body?.password || "");
  if (!safeEqual(username, ADMIN_USERNAME) || !safeEqual(password, ADMIN_PASSWORD)) {
    return res.status(401).json({ error: "ভুল Username অথবা Password" });
  }
  const expires = Math.floor(Date.now() / 1000) + 60 * 60 * 12;
  const payload = `${ADMIN_USERNAME}.${expires}`;
  const token = `${payload}.${sign(payload, ADMIN_SESSION_SECRET)}`;
  res.setHeader("Set-Cookie", `kg_admin_session=${token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200`);
  return res.status(200).json({ ok: true, username: ADMIN_USERNAME });
};