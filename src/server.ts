import express from "express";
import helmet from "helmet";
import cookieParser from "cookie-parser";
import argon2 from "argon2";
import { z } from "zod";
import { prisma } from "./db";
import { hash, makeLicenseKey, randomToken } from "./security";

const app = express();
app.use(helmet());
app.use(express.json({ limit: "20kb" }));
app.use(cookieParser());

const isProd = process.env.NODE_ENV === "production";
const cookieName = "rintaro_session";

interface DeviceRow { deviceHash: string }
interface AdminLicenseRow {
  id: string;
  keyPrefix: string;
  status: string;
  expiresAt: Date;
  maxDevices: number;
  user: { email: string };
}

async function auth(req: express.Request, res: express.Response, next: express.NextFunction) {
  const token = req.cookies?.[cookieName];
  if (!token) return res.status(401).json({ error: "Authentication required" });
  const session = await prisma.session.findUnique({
    where: { tokenHash: hash(token) }, include: { user: true }
  });
  if (!session || session.expiresAt < new Date()) {
    if (session) await prisma.session.delete({ where: { id: session.id } });
    res.clearCookie(cookieName);
    return res.status(401).json({ error: "Session expired" });
  }
  (req as any).user = session.user;
  next();
}
function admin(req: express.Request, res: express.Response, next: express.NextFunction) {
  if ((req as any).user?.role !== "ADMIN") return res.status(403).json({ error: "Admin only" });
  next();
}

app.get("/", (_req, res) => res.type("html").send(`<!doctype html>
<html><head><meta name="viewport" content="width=device-width,initial-scale=1"><title>R!NT4RO KEYAUTH</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#080d0b;color:#e9f5ee;font:15px Arial,sans-serif;min-height:100vh;display:grid;place-items:center}
main{width:min(560px,92vw);padding:34px;border:1px solid #244a36;border-radius:22px;background:linear-gradient(145deg,#111c16,#0b100d);box-shadow:0 20px 80px #0008}
small{color:#53d68b;letter-spacing:4px}h1{font-size:30px;margin:12px 0}p{color:#9eb5a6;line-height:1.6}input,button{width:100%;padding:13px;margin-top:10px;border-radius:9px;border:1px solid #315740;background:#0a130e;color:white}button{background:#1d8d50;border:0;font-weight:bold;cursor:pointer}pre{white-space:pre-wrap;color:#9fe2b8}
</style></head><body><main><small>PRIVATE LICENSE MANAGEMENT</small><h1>R!NT4RO KEYAUTH</h1><p>Secure license activation and administration portal.</p>
<input id="email" placeholder="Email" type="email"><input id="password" placeholder="Password" type="password"><button onclick="login()">SIGN IN</button><pre id="out">Admin access only. User accounts are created by the administrator.</pre></main>
<script>async function login(){let r=await fetch('/api/auth/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({email:email.value,password:password.value})});let j=await r.json();out.textContent=r.ok?'Signed in as '+j.user.email+' ('+j.user.role+')':(j.error||'Login failed');if(r.ok)location.href='/dashboard'}</script></body></html>`));

app.get("/dashboard", (_req, res) => res.redirect("/"));

app.post("/api/auth/login", async (req, res) => {
  const parsed = z.object({ email: z.string().email(), password: z.string().min(1) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid input" });
  const user = await prisma.user.findUnique({ where: { email: parsed.data.email.toLowerCase() } });
  if (!user || !(await argon2.verify(user.passwordHash, parsed.data.password)))
    return res.status(401).json({ error: "Invalid email or password" });
  const token = randomToken();
  await prisma.session.create({ data: { tokenHash: hash(token), userId: user.id, expiresAt: new Date(Date.now() + 7*86400000) } });
  res.cookie(cookieName, token, { httpOnly: true, secure: isProd, sameSite: "strict", path: "/", maxAge: 7*86400000 });
  res.json({ user: { id: user.id, email: user.email, role: user.role } });
});

app.post("/api/auth/logout", auth, async (req, res) => {
  const token = req.cookies?.[cookieName];
  if (token) await prisma.session.deleteMany({ where: { tokenHash: hash(token) } });
  res.clearCookie(cookieName, { httpOnly: true, secure: isProd, sameSite: "strict", path: "/" });
  res.json({ ok: true });
});

app.get("/api/me", auth, (req, res) => {
  const u = (req as any).user;
  res.json({ id: u.id, email: u.email, role: u.role });
});

app.post("/api/admin/users", auth, admin, async (req, res) => {
  const parsed = z.object({ email: z.string().email(), password: z.string().min(12) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Valid email and password of at least 12 characters required" });
  const user = await prisma.user.create({
    data: { email: parsed.data.email.toLowerCase(), passwordHash: await argon2.hash(parsed.data.password) },
    select: { id: true, email: true, role: true }
  });
  res.status(201).json(user);
});

app.post("/api/admin/licenses", auth, admin, async (req, res) => {
  const parsed = z.object({ userId: z.string(), days: z.number().int().min(1).max(3650), maxDevices: z.number().int().min(1).max(10).default(1) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid license settings" });
  const key = makeLicenseKey();
  const license = await prisma.license.create({ data: {
    keyHash: hash(key), keyPrefix: key.slice(0, 9), userId: parsed.data.userId,
    expiresAt: new Date(Date.now() + parsed.data.days * 86400000), maxDevices: parsed.data.maxDevices
  }});
  res.status(201).json({ id: license.id, key, expiresAt: license.expiresAt });
});

app.post("/api/license/activate", auth, async (req, res) => {
  const parsed = z.object({ key: z.string().min(10), deviceId: z.string().min(8).max(200) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid input" });
  const license = await prisma.license.findUnique({ where: { keyHash: hash(parsed.data.key) }, include: { devices: true } });
  if (!license || license.userId !== (req as any).user.id || license.status !== "ACTIVE" || license.expiresAt <= new Date())
    return res.status(403).json({ valid: false, error: "License invalid, expired, or unavailable" });
  const deviceHash = hash(parsed.data.deviceId);
  const existing = license.devices.some((d: DeviceRow) => d.deviceHash === deviceHash);
  if (!existing && license.devices.length >= license.maxDevices) return res.status(403).json({ valid: false, error: "Device limit reached" });
  if (!existing) await prisma.licenseDevice.create({ data: { licenseId: license.id, deviceHash } });
  res.json({ valid: true, expiresAt: license.expiresAt });
});

app.post("/api/license/validate", auth, async (req, res) => {
  const parsed = z.object({ key: z.string().min(10), deviceId: z.string().min(8).max(200) }).safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid input" });
  const license = await prisma.license.findUnique({ where: { keyHash: hash(parsed.data.key) }, include: { devices: true } });
  const valid = !!license && license.userId === (req as any).user.id && license.status === "ACTIVE" &&
    license.expiresAt > new Date() && license.devices.some((d: DeviceRow) => d.deviceHash === hash(parsed.data.deviceId));
  res.json({ valid, expiresAt: valid ? license!.expiresAt : null });
});

app.get("/api/admin/licenses", auth, admin, async (_req, res) => {
  const licenses = await prisma.license.findMany({ include: { user: { select: { email: true } } }, orderBy: { createdAt: "desc" } });
  res.json(licenses.map((l: AdminLicenseRow) => ({ id: l.id, keyPrefix: l.keyPrefix, email: l.user.email, status: l.status, expiresAt: l.expiresAt, maxDevices: l.maxDevices })));
});

const port = Number(process.env.PORT || 10000);
app.listen(port, () => console.log(`R!NT4RO KEYAUTH API listening on ${port}`));
