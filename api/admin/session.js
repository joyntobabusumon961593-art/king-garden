const crypto = require("node:crypto");
function sign(value, secret) {
  return crypto.createHmac("sha256", secret).update(value).digest("base64url");
}
function valid(token, username, secret) {
  if (!token) return false;
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const [name, exp, mac] = parts;
  if (name !== username || !/^\\d+$/.test(exp) || Number(exp) < Math.floor(Date.now() / 1000)) return false;
  const expected = sign(`${name}.${exp}`, secret);
  const a = Buffer.from(mac), b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
module.exports = (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  const { ADMIN_USERNAME, ADMIN_SESSION_SECRET } = process.env;
  if (!ADMIN_USERNAME || !ADMIN_SESSION_SECRET) return res.status(503).json({ authenticated: false });
  const cookies = Object.fromEntries((req.headers.cookie || "").split(";").map(v => v.trim().split(/=(.*)/s).slice(0,2)).filter(v => v.length === 2));
  const authenticated = valid(cookies.kg_admin_session, ADMIN_USERNAME, ADMIN_SESSION_SECRET);
  return res.status(200).json({ authenticated, username: authenticated ? ADMIN_USERNAME : null });
};