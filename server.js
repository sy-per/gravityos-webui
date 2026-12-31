#!/usr/bin/env node
// GravityOS WebUI Backend v2
"use strict";
const express  = require("express");
const http     = require("http");
const { WebSocketServer } = require("ws");
const si       = require("systeminformation");
const { exec, execFile, execFileSync, execSync, spawn } = require("child_process");
const { promisify } = require("util");
const path     = require("path");
const fs       = require("fs");
const crypto   = require("crypto");
const os       = require("os");
const net      = require("net");
let Dockerode; try { Dockerode = require("dockerode"); } catch {}
let multer; try { multer = require("multer"); } catch {}

const execAsync = promisify(exec);
// Un disque qui cale (pont USB défaillant, SSD saturé…) laisse les processus qui le touchent bloqués en attente
// disque ("D") : df/stat ne reviennent plus, et sans garde-fou une seule requête vers ce volume figeait les métriques
// et l'interface. execLimited rend la main au bout de "ms" (la commande bloquée est abandonnée, pas attendue).
function execLimited(cmd, ms = 5000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("délai dépassé : " + cmd.split(" ")[0])), ms);
    execAsync(cmd, { timeout: ms }).then((r) => { clearTimeout(t); resolve(r); }, (e) => { clearTimeout(t); reject(e); });
  });
}
// Occupation des volumes pour les widgets : une seule lecture à la fois (jamais empilée), partagée entre tous les
// clients WebSocket, au plus toutes les 10 s, avec un délai maximal ; en cas de blocage on garde la dernière valeur.
let fsSizeCache = { at: 0, value: [], pending: null };
function getFsSizeCached() {
  const now = Date.now();
  if (fsSizeCache.pending) return fsSizeCache.pending;
  if (now - fsSizeCache.at < 10000) return Promise.resolve(fsSizeCache.value);
  const read = Promise.race([si.fsSize(), new Promise((_, rej) => setTimeout(() => rej(new Error("fsSize bloqué")), 4000))])
    .then((v) => { fsSizeCache.value = v; }, () => {})
    .finally(() => { fsSizeCache.at = Date.now(); fsSizeCache.pending = null; })
    .then(() => fsSizeCache.value);
  fsSizeCache.pending = read;
  return read;
}
const app    = express();
const server = http.createServer(app);

// Filet de sécurité — sans ça, Node (≥15) termine TOUT le process sur la
// moindre rejection de promesse jamais attrapée (ex: un callback "fire and
// forget" passé à runJob() qui échoue après coup, comme la création du
// raccourci après une installation Magasin). Un service NAS de fond ne doit
// jamais tomber pour une erreur async isolée — bug réel découvert : une
// installation Frigate réussie mais sans raccourci créé, corrélée à des
// arrêts intempestifs du backend observés pendant cette session de tests.
// On journalise et on continue, jamais process.exit().
process.on("unhandledRejection", (reason) => {
  console.error("Rejection non gérée (le service continue) :", reason);
});
process.on("uncaughtException", (err) => {
  console.error("Exception non gérée (le service continue) :", err);
});

// WebSocket server pour les métriques (/)
const wss = new WebSocketServer({ noServer: true });
// WebSocket server pour le terminal (/terminal)
const wssTerminal = new WebSocketServer({ noServer: true });
// WebSocket server pour la console VM (/vnc/<vm>) : pont RFB authentifié,
// protocole "binary" attendu par noVNC. Remplace websockify, qui écoutait
// sur toutes les interfaces (ports 6900-6999) sans aucune authentification.
const wssVnc = new WebSocketServer({ noServer: true, handleProtocols: (protocols) => (protocols.has("binary") ? "binary" : false) });
wssVnc.on("connection", (ws, req, port) => {
  const sock = net.connect(port, "127.0.0.1");
  sock.on("data", d => { if (ws.readyState === 1) ws.send(d, { binary: true }); });
  sock.on("close", () => { try { ws.close(); } catch {} });
  sock.on("error", () => { try { ws.close(); } catch {} });
  ws.on("message", d => { if (!sock.destroyed) sock.write(d); });
  ws.on("close", () => sock.destroy());
  ws.on("error", () => sock.destroy());
});

// Routing des connexions WebSocket selon le path
server.on("upgrade", (req, socket, head) => {
  if (req.url.startsWith("/terminal")) {
    wssTerminal.handleUpgrade(req, socket, head, ws => {
      wssTerminal.emit("connection", ws, req);
    });
  } else if (req.url.startsWith("/vnc/")) {
    const name = decodeURIComponent(req.url.slice(5).split("?")[0]);
    if (!validSid(getSid(req)) || !/^[A-Za-z0-9._-]{1,64}$/.test(name)) {
      socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
      socket.destroy();
      return;
    }
    vncPortFor(name)
      .then(port => wssVnc.handleUpgrade(req, socket, head, ws => wssVnc.emit("connection", ws, req, port)))
      .catch(() => { socket.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n"); socket.destroy(); });
  } else {
    wss.handleUpgrade(req, socket, head, ws => {
      wss.emit("connection", ws, req);
    });
  }
});
const docker = Dockerode ? new Dockerode({ socketPath: "/var/run/docker.sock" }) : null;
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// ── Config ────────────────────────────────────────────────────────────────────
const CFG      = "/etc/gravity";
const CREDS    = `${CFG}/credentials`;
const SESSIONS = `${CFG}/sessions.json`;
const WIZARD   = `${CFG}/.wizard_done`;

// ── Identifiants WebUI ────────────────────────────────────────────────────────
// /etc/gravity/credentials (600), 2 lignes : l'utilisateur, puis son mot de passe
// HACHÉ en scrypt ("scrypt$N$r$p$sel$hash"). Un fichier lu ne livre plus le mot
// de passe (qui servait aussi à root, Samba, WebDAV...). L'ancien format (mot de
// passe en clair, écrit aussi par l'installeur sur disque) reste lu, puis est
// converti au démarrage (migrateCredentialsHash).
const SCRYPT_N = 32768, SCRYPT_R = 8, SCRYPT_P = 1, SCRYPT_KEYLEN = 32;
const scryptAsync = promisify(crypto.scrypt);
const scryptMaxmem = (N, r) => 256 * N * r; // 128*N*r requis, marge x2
async function hashPassword(pw) {
  const salt = crypto.randomBytes(16);
  const key = await scryptAsync(String(pw), salt, SCRYPT_KEYLEN, { N: SCRYPT_N, r: SCRYPT_R, p: SCRYPT_P, maxmem: scryptMaxmem(SCRYPT_N, SCRYPT_R) });
  return `scrypt$${SCRYPT_N}$${SCRYPT_R}$${SCRYPT_P}$${salt.toString("base64")}$${key.toString("base64")}`;
}
function parseHash(stored) {
  const m = /^scrypt\$(\d{1,7})\$(\d{1,3})\$(\d{1,3})\$([A-Za-z0-9+\/=]+)\$([A-Za-z0-9+\/=]+)$/.exec(String(stored ?? ""));
  if (!m) return null;
  const N = +m[1], r = +m[2], p = +m[3];
  if (N < 2 || (N & (N - 1)) !== 0 || N > (1 << 18) || r < 1 || r > 32 || p < 1 || p > 16) return null;
  const salt = Buffer.from(m[4], "base64"), key = Buffer.from(m[5], "base64");
  if (salt.length < 8 || key.length < 16) return null;
  return { N, r, p, salt, key };
}
// Ancien format (clair) accepté, comparaison à temps constant.
async function verifyPassword(pw, stored) {
  const h = parseHash(stored);
  if (!h) return safeEq(pw ?? "", stored ?? "");
  const key = await scryptAsync(String(pw ?? ""), h.salt, h.key.length, { N: h.N, r: h.r, p: h.p, maxmem: scryptMaxmem(h.N, h.r) });
  return key.length === h.key.length && crypto.timingSafeEqual(key, h.key);
}

// { user, stored (haché ou, ancien format, clair), plain (clair SEULEMENT si le
// fichier est encore à l'ancien format, sinon null), valid }
function getCreds() {
  try {
    const l = fs.readFileSync(CREDS,"utf8").trim().split("\n");
    if (l[0] && l[1]) return { user: l[0], stored: l[1], plain: parseHash(l[1]) ? null : l[1], valid: true };
  } catch {}
  // Identifiants d'usine seulement tant que l'assistant n'est pas terminé (ISO
  // neuve). Ensuite, un fichier absent ou illisible ne doit JAMAIS rouvrir
  // gravity/gravity : aucun compte n'est alors accepté.
  return fs.existsSync(WIZARD)
    ? { user: "", stored: "", plain: null, valid: false }
    : { user: "gravity", stored: "gravity", plain: null, valid: true };
}
// ── Sessions ──────────────────────────────────────────────────────────────────
let sess = {};
try { sess = JSON.parse(fs.readFileSync(SESSIONS,"utf8")); } catch {}
function saveSess() { try { fs.writeFileSync(SESSIONS, JSON.stringify(sess), { mode: 0o600 }); fs.chmodSync(SESSIONS, 0o600); } catch {} }
function newSid() { const s = crypto.randomBytes(32).toString("hex"); sess[s] = Date.now(); saveSess(); return s; }
function validSid(s) { if (!s||!sess[s]) return false; if (Date.now()-sess[s]>8*3600*1000) { delete sess[s]; return false; } sess[s]=Date.now(); return true; }
function getSid(req) { return (req.headers.cookie||"").match(/gravity_sid=([a-f0-9]+)/)?.[1]; }
function auth(req, res, next) { if (validSid(getSid(req))) return next(); res.status(401).json({ error:"Session expirée", redirect:"/login.html" }); }
function isLive() { return fs.existsSync("/run/live")||fs.existsSync("/lib/live/mount/medium"); }

// ── Auth ──────────────────────────────────────────────────────────────────────
// Limitation des essais : sans elle, un mot de passe se devine par force brute
// (illimité, surtout si l'accès externe est activé). Par adresse IP : 5 échecs
// en 15 min => blocage 15 min (réseau local : 10 échecs => 2 min, pour ne pas
// verrouiller le propriétaire sur une faute de frappe). Ralentissement global
// si des centaines d'échecs arrivent de partout (attaque distribuée).
// IP cliente : X-Real-IP posé par nginx, crédible seulement s'il vient de la
// boucle locale (Node n'écoute que là) ; sinon l'adresse de la socket.
const loginFails = new Map(); // ip -> { count, first, lockedUntil }
let globalLoginFails = [];
function clientIp(req) {
  const sock = req.socket.remoteAddress || "";
  const loopback = sock === "127.0.0.1" || sock === "::1" || sock === "::ffff:127.0.0.1";
  const real = req.headers["x-real-ip"];
  return (loopback && typeof real === "string" && real.trim()) ? real.trim() : sock.replace(/^::ffff:/, "");
}
function isPrivateIp(ip) {
  return /^(127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(ip) || ip === "::1" || /^(fc|fd|fe80)/i.test(ip);
}
function safeEq(a, b) {
  const ha = crypto.createHash("sha256").update(String(a)).digest();
  const hb = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}
setInterval(() => {
  const now = Date.now();
  for (const [ip, r] of loginFails) if (r.lockedUntil < now && now - r.first > 15*60*1000) loginFails.delete(ip);
}, 10*60*1000).unref();
app.post("/api/auth/login", async (req,res) => {
  const { username, password } = req.body || {};
  const ip = clientIp(req);
  const lan = isPrivateIp(ip);
  const now = Date.now();
  const rec = loginFails.get(ip);
  if (rec && rec.lockedUntil > now) {
    const secs = Math.ceil((rec.lockedUntil - now) / 1000);
    res.setHeader("Retry-After", String(secs));
    return res.status(429).json({ error: `Trop de tentatives. Réessayez dans ${secs > 90 ? Math.ceil(secs/60) + " min" : secs + " s"}.` });
  }
  globalLoginFails = globalLoginFails.filter(t => now - t < 10*60*1000);
  if (globalLoginFails.length >= 100) await new Promise(r => setTimeout(r, 2000));
  const c = getCreds();
  const okUser = safeEq(username ?? "", c.user);
  const okPass = c.valid ? await verifyPassword(password ?? "", c.stored) : false;
  if (c.valid && okUser && okPass) {
    loginFails.delete(ip);
    const sid = newSid();
    const secure = req.headers["x-forwarded-proto"] === "https" ? "; Secure" : "";
    res.setHeader("Set-Cookie", `gravity_sid=${sid}; Path=/; HttpOnly; SameSite=Strict${secure}`);
    return res.json({ ok:true, wizardDone: fs.existsSync(WIZARD) });
  }
  globalLoginFails.push(now);
  const r = rec && now - rec.first < 15*60*1000 ? rec : { count: 0, first: now, lockedUntil: 0 };
  r.count++;
  if (r.count >= (lan ? 10 : 5)) { r.lockedUntil = now + (lan ? 2*60*1000 : 15*60*1000); r.count = 0; r.first = now; console.error(`Connexion WebUI : trop d'échecs depuis ${ip}, accès bloqué`); }
  loginFails.set(ip, r);
  res.status(401).json({ error:"Identifiants incorrects" });
});
app.post("/api/auth/logout", (req,res) => { const s=getSid(req); if(s) delete sess[s]; res.setHeader("Set-Cookie","gravity_sid=; Path=/; Max-Age=0"); res.json({ok:true}); });
app.get("/api/auth/status",  (req,res) => res.json({ authenticated: validSid(getSid(req)), wizardDone: fs.existsSync(WIZARD), isLive: isLive() }));
// Rôle effectif de la session WebUI en cours — l'authentification reste un
// identifiant unique partagé (getCreds().user), donc "l'utilisateur connecté"
// est toujours ce même compte ; on résout son rôle réel (intégré ou
// personnalisé) pour que le bureau puisse masquer les applications non
// accordées (voir userRoleId()/loadRoles() plus bas dans ce fichier).
app.get("/api/auth/me", auth, async(req,res) => {
  try {
    const username = getCreds().user;
    const roleId = await userRoleId(username);
    const role = loadRoles().find(r=>r.id===roleId) || BUILTIN_ROLES[0];
    res.json({ username, roleId, isAdmin: !!role.isAdmin, apps: role.apps, volumes: role.volumes });
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ── Wizard (pas besoin d'auth — c'est la 1ère config) ─────────────────────────
app.post("/api/wizard/complete", async (req,res) => {
  // Route sans authentification par nature (1re configuration) : elle ne doit
  // JAMAIS pouvoir rejouer une fois l'assistant terminé, sinon n'importe qui
  // sur le réseau réécrit le mot de passe root et les identifiants WebUI.
  if (fs.existsSync(WIZARD)) return res.status(403).json({ error:"L'assistant de configuration est déjà terminé" });
  const { hostname, username, password, timezone } = req.body;
  // Le mode "Essayer" du Live CD (session éphémère, rien n'est conservé) utilise
  // volontairement gravity/gravity ; partout ailleurs ce mot de passe est refusé.
  if (username && password && isFactoryPassword(password) && !isLive()) return res.status(400).json({ error:"Ce mot de passe est celui d'usine, choisissez-en un autre" });
  if (typeof password === "string" && /[\r\n\0]/.test(password)) return res.status(400).json({ error:"Mot de passe invalide (retour à la ligne interdit)" });
  if (timezone !== undefined && timezone !== "" && !/^[A-Za-z0-9_+\/-]{1,64}$/.test(String(timezone))) return res.status(400).json({ error:"Fuseau horaire invalide" });
  try {
    if (hostname) await execAsync(`hostnamectl set-hostname ${sh(String(hostname).replace(/[^a-zA-Z0-9-]/g,""))}`).catch(()=>{});
    if (username && password) {
      const u = username.replace(/[^a-zA-Z0-9_-]/g,"");
      await ensureSharedGroup();
      await execAsync(`id ${sh(u)} 2>/dev/null || useradd -m -s /bin/bash -G sudo,libvirt,kvm,docker,${SHARED_GROUP} ${sh(u)}`).catch(()=>{});
      // root est verrouillé (plus de mot de passe partagé) : l'admin doit pouvoir sudo
      await execAsync(`usermod -aG sudo ${sh(u)}`).catch(()=>{});
      await execAsync(`echo ${sh(`${u}:${password}`)} | chpasswd`);
      fs.mkdirSync(CFG,{recursive:true});
      fs.writeFileSync(CREDS,`${u}\n${await hashPassword(password)}\n`,{mode:0o600});
      await execAsync(`(echo ${sh(password)}; echo ${sh(password)}) | smbpasswd -a ${sh(u)} -s 2>/dev/null`).catch(()=>{});
    }
    fs.writeFileSync(WIZARD, new Date().toISOString());
    await neutralizeDefaultAccounts();
    await initServiceAccessAfterWizard();
    if (timezone) await execAsync(`timedatectl set-timezone ${sh(String(timezone))}`).catch(()=>{});
    fs.writeFileSync(WIZARD, new Date().toISOString());
    res.json({ ok:true });
  } catch(e) { res.status(500).json({ error:e.message }); }
});

// /install reste une page HTML à part (installeur disque du Live CD, en
// dehors du périmètre de la SPA Gravity2 — accessible sans auth, avant même
// le wizard, comme avant)
app.get("/install",     (req,res) => res.sendFile(path.join(__dirname,"web","install.html")));
app.get("/install.html",(req,res) => res.sendFile(path.join(__dirname,"web","install.html")));

// ── Routing principal ─────────────────────────────────────────────────────────
// Le frontend (Gravity2, SPA React) gère lui-même l'affichage wizard/login/
// desktop selon la réponse de GET /api/auth/status — plus de redirection
// serveur ni de pages HTML séparées pour /login.html ou /wizard.html.
app.use(express.static(path.join(__dirname,"web")));
// Fichiers statiques noVNC (canvas VNC en JS pur, installés localement par le
// paquet Debian "novnc" — pas de dépendance CDN), utilisés pour ouvrir la
// console d'une VM en plein écran dans un nouvel onglet (vnc.html) en plus
// du canvas intégré à l'app. DOIT être enregistré avant le catch-all SPA
// ci-dessous : Express matche les routes dans l'ordre d'enregistrement, et
// le catch-all interceptait déjà /novnc/vnc.html avant qu'il n'atteigne
// jamais ce middleware — /novnc n'était donc jamais réellement joignable
// malgré son existence, bug découvert en testant l'ouverture réelle de
// vnc.html dans le navigateur (retombait sur index.html au lieu du fichier).
if (fs.existsSync("/usr/share/novnc")) app.use("/novnc", express.static("/usr/share/novnc"));
// Toute route non-API qui ne correspond à aucun fichier statique retombe sur
// la SPA (utile si on ajoute un jour du routing côté client, ex. /files).
app.get(/^(?!\/api\/).*/, (req,res) => res.sendFile(path.join(__dirname,"web","index.html")));

// ── WebSocket Terminal ────────────────────────────────────────────────────────
wssTerminal.on("connection", (ws, req) => {
  // Auth via cookie
  if (!validSid((req.headers.cookie||"").match(/gravity_sid=([a-f0-9]+)/)?.[1])) {
    ws.close(4401, "Unauthorized"); return;
  }
  const send = d => { try{ ws.send(JSON.stringify({type:"output",data:d})); }catch{} };
  let pty = null;
  try { pty = require("node-pty"); } catch {}

  if (pty) {
    const t = pty.spawn("/bin/bash", [], {
      name:"xterm-256color", cols:120, rows:40,
      // cwd explicite requis : sans lui, node-pty hérite du cwd du process
      // Node (le dossier de lancement du serveur, ex. ~/gravityos-next-backend)
      // au lieu du dossier par défaut du shell — HOME seul ne suffit pas.
      cwd:"/root",
      env:{...process.env, TERM:"xterm-256color", LANG:"fr_FR.UTF-8", HOME:"/root"}
    });
    t.onData(d => send(d));
    ws.on("message", raw => {
      try {
        const m = JSON.parse(raw);
        if (m.type==="input")  t.write(m.data);
        if (m.type==="resize") t.resize(Math.max(2,m.cols), Math.max(2,m.rows));
      } catch { t.write(String(raw)); }
    });
    ws.on("close", () => { try{ t.kill(); }catch{} });
  } else {
    // Fallback sans pty
    const { spawn } = require("child_process");
    const shell = spawn("/bin/bash", ["--login"], {
      cwd:"/root",
      env:{...process.env, TERM:"xterm", LANG:"fr_FR.UTF-8", HOME:"/root"},
      stdio:["pipe","pipe","pipe"]
    });
    shell.stdout.on("data", d => send(d.toString()));
    shell.stderr.on("data", d => send(d.toString()));
    shell.on("close", () => send("\r\n[Session terminée]\r\n"));
    ws.on("message", raw => {
      try { const m=JSON.parse(raw); if(m.type==="input") shell.stdin.write(m.data); }
      catch { shell.stdin.write(String(raw)); }
    });
    ws.on("close", () => { try{ shell.kill(); }catch{} });
    send("\r\n\x1b[33m[Mode dégradé — node-pty non disponible]\x1b[0m\r\n");
  }
});

// Puissance CPU réelle via RAPL (Intel) — /sys/class/powercap n'existe que sur
// ce type de matériel, jamais garanti (VirtualBox/ARM/AMD sans RAPL exposé) :
// lu en best-effort, le widget affiche juste la température si indisponible
// plutôt que d'inventer une valeur.
const RAPL_ENERGY_PATH = "/sys/class/powercap/intel-rapl:0/energy_uj";
const RAPL_MAX_PATH = "/sys/class/powercap/intel-rapl:0/max_energy_range_uj";
function readRaplEnergyUj() {
  try { return parseInt(fs.readFileSync(RAPL_ENERGY_PATH,"utf8"),10); }
  catch { return null; }
}
let raplMaxRange = null;
try { raplMaxRange = parseInt(fs.readFileSync(RAPL_MAX_PATH,"utf8"),10); } catch {}

// ── WebSocket Métriques ───────────────────────────────────────────────────────
wss.on("connection", (ws, req) => {
  if (!validSid((req.headers.cookie||"").match(/gravity_sid=([a-f0-9]+)/)?.[1])) {
    ws.close(4401); return;
  }
  let iv;
  let lastRapl = { energy: readRaplEnergyUj(), time: Date.now() };
  let pushing = false;
  async function push() {
    if (pushing) return; // la lecture précédente n'est pas finie (disque lent) : on n'en empile pas une autre
    pushing = true;
    try {
      const [cpu,mem,net,temp,disk] = await Promise.all([si.currentLoad(),si.mem(),si.networkStats(),si.cpuTemperature(),getFsSizeCached()]);
      // mem.used = total - free, ce qui compte le cache disque (pages
      // Samba/NFS/Docker mises en cache par le noyau) comme "utilisé" alors
      // que Linux le libère instantanément dès qu'un process en a besoin —
      // un NAS qui sert des fichiers affiche donc presque toujours un
      // mem.used proche de 100% même à vide, sans aucune pression mémoire
      // réelle (signalé par un utilisateur réel : widget à 98% avec 8 Go
      // alors qu'aucun processus ne consommait plus de 121 Mo). mem.available
      // (libre + cache récupérable) est la métrique correcte, celle utilisée
      // par "free -h" (colonne "disponible") et htop.
      const ramUsed = mem.total - mem.available;

      let cpuWatts = null;
      const energyNow = readRaplEnergyUj();
      if (energyNow != null && lastRapl.energy != null) {
        const dt = (Date.now() - lastRapl.time) / 1000;
        let dEnergy = energyNow - lastRapl.energy;
        if (dEnergy < 0 && raplMaxRange) dEnergy += raplMaxRange; // wrap du compteur
        if (dEnergy >= 0 && dt > 0) cpuWatts = Math.round((dEnergy / 1e6 / dt) * 10) / 10;
      }
      lastRapl = { energy: energyNow, time: Date.now() };

      ws.send(JSON.stringify({ type:"metrics", cpu:Math.round(cpu.currentLoad), cpuCores:cpu.cpus.map(c=>Math.round(c.load)), cpuWatts, ram:{used:ramUsed,total:mem.total,pct:Math.round(ramUsed/mem.total*100)}, net:net[0]?{rx:net[0].rx_sec,tx:net[0].tx_sec}:{rx:0,tx:0}, temp:temp.main||0, disks:disk.map(d=>({fs:d.fs,used:d.used,size:d.size,pct:Math.round(d.use)})) }));
    } catch {}
    finally { pushing = false; }
  }
  iv = setInterval(push, 2000); push();
  ws.on("close",()=>clearInterval(iv));
});

// ══════════════════════════════════════════════════════════════════════════════
//  SYSTÈME
// ══════════════════════════════════════════════════════════════════════════════
app.get("/api/system", auth, async (req,res) => {
  const [os,cpu,mem,t] = await Promise.all([si.osInfo(),si.cpu(),si.mem(),si.time()]);
  res.json({ os, cpu, mem, uptime:t.uptime, hostname:os.hostname, isLive:isLive() });
});
// Processus triés par RAM — pour que l'utilisateur puisse voir concrètement
// ce qui consomme la mémoire du NAS (demande explicite suite à un système
// qui sature en RAM sans rien installé), plutôt qu'un simple pourcentage
// global sans détail exploitable.
app.get("/api/system/top-processes", auth, async (req,res) => {
  try {
    const { list } = await si.processes();
    const top = list
      .slice()
      .sort((a,b) => b.mem - a.mem)
      .slice(0, 15)
      .map(p => ({ pid: p.pid, name: p.name, cpu: Math.round((p.cpu||0)*10)/10, memPct: Math.round((p.mem||0)*10)/10, memMB: Math.round((p.memRss||0)/1024) }));
    res.json(top);
  } catch(e) { res.status(500).json({error:e.message}); }
});
// Interface réseau active (nom + IPv4) — utilisé par l'onglet "Informations
// générales" des Paramètres, distinct des réseaux libvirt (/api/networks)
app.get("/api/system/network", auth, async (req,res) => {
  try {
    const ifaces = await si.networkInterfaces();
    const list = Array.isArray(ifaces) ? ifaces : [ifaces];
    const iface = list.find(i => i.ip4 && !i.internal && i.operstate==="up") || list.find(i => i.ip4 && !i.internal) || null;
    res.json({ iface: iface?.iface || "—", ip4: iface?.ip4 || "—" });
  } catch(e) { res.status(500).json({error:e.message}); }
});
// Redémarrage nécessaire ? (fichier posé par les paquets, ou noyau installé
// plus récent que celui qui tourne) + éventuel redémarrage déjà planifié.
let rebootServices = [];
function rebootReasons() {
  const reasons = [];
  rebootServices = [];
  // needrestart -b (batch) : état du noyau/microcode + services qui utilisent
  // encore d'anciennes bibliothèques (ex. libssl mise à jour). Repli sur les
  // vérifications manuelles ci-dessous s'il n'est pas installé.
  let usedNeedrestart = false;
  try {
    if (cmdExists("needrestart")) {
      const out = execSync("needrestart -b 2>/dev/null", { timeout: 30000 }).toString();
      usedNeedrestart = true;
      const ksta = parseInt((out.match(/NEEDRESTART-KSTA:\s*(\d)/) || [])[1], 10);
      const kcur = (out.match(/NEEDRESTART-KCUR:\s*(\S+)/) || [])[1];
      const kexp = (out.match(/NEEDRESTART-KEXP:\s*(\S+)/) || [])[1];
      if (ksta >= 2 && kexp) reasons.push(`Nouveau noyau installé (${kexp}), le noyau actuel est ${kcur || "?"}`);
      const usta = parseInt((out.match(/NEEDRESTART-USTA:\s*(\d)/) || [])[1], 10);
      if (usta >= 2) reasons.push("Mise à jour du microcode du processeur");
      const svcs = [...out.matchAll(/NEEDRESTART-SVC:\s*(\S+)/g)].map(m => m[1].replace(/\.service$/, ""));
      // Les services (wsdd, etc.) ne sont PAS une raison de redémarrer : needrestart
      // en signale à tort juste après un démarrage (scripts Python/Perl). Seuls le
      // noyau et le microcode exigent un vrai redémarrage.
      rebootServices = svcs;
    }
  } catch {}
  if (usedNeedrestart) return reasons;
  try {
    if (fs.existsSync("/var/run/reboot-required")) {
      let pkgs = "";
      try { pkgs = fs.readFileSync("/var/run/reboot-required.pkgs", "utf8").trim().split("\n").filter(Boolean).join(", "); } catch {}
      reasons.push(pkgs ? `Mise à jour de : ${pkgs}` : "Une mise à jour demande un redémarrage");
    }
    const running = execSync("uname -r").toString().trim();
    const kernels = fs.readdirSync("/boot").filter(f => f.startsWith("vmlinuz-")).map(f => f.slice(8));
    if (kernels.length) {
      const newest = kernels.slice().sort((a, b) => a.localeCompare(b, undefined, { numeric: true })).pop();
      if (newest !== running && newest.localeCompare(running, undefined, { numeric: true }) > 0)
        reasons.push(`Nouveau noyau installé (${newest}), le noyau actuel est ${running}`);
    }
  } catch {}
  return reasons;
}
function scheduledReboot() {
  try {
    const t = fs.readFileSync("/run/systemd/shutdown/scheduled", "utf8");
    const usec = parseInt((t.match(/^USEC=(\d+)/m) || [])[1], 10);
    if (usec && /^MODE=reboot/m.test(t)) return new Date(usec / 1000).toISOString();
  } catch {}
  return null;
}
app.get("/api/system/reboot-status", auth, (req,res) => {
  const reasons = rebootReasons();
  res.json({ required: reasons.length > 0, reasons, services: rebootServices, scheduled: scheduledReboot() });
});
// Planifie un redémarrage dans N minutes (shutdown -r : géré par systemd,
// pas perdu si l'interface est fermée) ; DELETE l'annule.
app.post("/api/system/reboot-schedule", auth, async (req,res) => {
  const minutes = Math.round(Number(req.body?.minutes));
  if (!Number.isFinite(minutes) || minutes < 1 || minutes > 60*24*30) return res.status(400).json({error:"Délai invalide (1 minute à 30 jours)"});
  try {
    await execAsync("shutdown -c 2>/dev/null || true");
    await execAsync(`shutdown -r +${minutes} "Redémarrage planifié depuis GravityOS"`);
    res.json({ ok:true, scheduled: scheduledReboot() });
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.delete("/api/system/reboot-schedule", auth, async (req,res) => {
  try { await execAsync("shutdown -c 2>/dev/null || true"); res.json({ok:true}); }
  catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/system/reboot",   auth, (req,res) => { res.json({ok:true}); setTimeout(()=>exec("systemctl reboot"),1000); });
app.post("/api/system/shutdown", auth, (req,res) => { res.json({ok:true}); setTimeout(()=>exec("systemctl poweroff"),1000); });
app.post("/api/system/change-password", auth, async (req,res) => {
  const { username, password } = req.body || {};
  if (typeof password !== "string" || !password) return res.status(400).json({error:"Mot de passe requis"});
  if (/[\r\n\0]/.test(password)) return res.status(400).json({error:"Mot de passe invalide (retour à la ligne interdit)"});
  if (isFactoryPassword(password)) return res.status(400).json({error:"Ce mot de passe est celui d'usine, choisissez-en un autre"});
  try {
    const u = (username||"gravity").replace(/[^a-zA-Z0-9_-]/g,"");
    await ensureSharedGroup();
    await execAsync(`id ${sh(u)} &>/dev/null || useradd -m -s /bin/bash -G sudo,libvirt,kvm,docker,${SHARED_GROUP} ${sh(u)}`);
    await execAsync(`echo ${sh(`${u}:${password}`)} | chpasswd`);
    fs.writeFileSync(CREDS,`${u}\n${await hashPassword(password)}\n`,{mode:0o600});
    // Samba gardait l'ancien mot de passe après un changement depuis les réglages
    await execAsync(`(echo ${sh(password)}; echo ${sh(password)}) | smbpasswd -a ${sh(u)} -s 2>/dev/null`).catch(()=>{});
    await neutralizeDefaultAccounts();
    await refreshWebdavAuth();
    await applySmbAccess();
    res.json({ok:true});
  } catch(e) { res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  INSTALLATION SUR DISQUE
// ══════════════════════════════════════════════════════════════════════════════
// L'installeur écrase un disque entier : il n'existe que sur le Live CD,
// jamais sur un NAS installé (routes sans authentification par nature).
function liveOnly(req, res, next) { if (isLive()) return next(); res.status(403).json({ error:"Disponible uniquement depuis le Live CD" }); }
app.get("/api/install/disks", liveOnly, async (req,res) => {
  try {
    const { stdout } = await execAsync("lsblk -J -o NAME,SIZE,MODEL,TYPE,MOUNTPOINT 2>/dev/null");
    const disks = (JSON.parse(stdout).blockdevices||[]).filter(d=>d.type==="disk");
    res.json(disks);
  } catch(e) { res.status(500).json({error:e.message}); }
});

// Status d'installation (step, progress, done, error)
let installStatus = { running:false, step:0, stepName:"", progress:0, done:false, error:null };

app.get("/api/install/status", liveOnly, (req,res) => res.json(installStatus));

app.post("/api/install/start", liveOnly, (req,res) => {
  const { disk, hostname, username, password, timezone } = req.body;
  if (!disk||!password) return res.status(400).json({error:"disk et password requis"});
  const safeDisk     = disk.replace(/[^a-zA-Z0-9]/g,"");
  const safeHostname = (hostname||"gravity-nas").replace(/[^a-zA-Z0-9-]/g,"");
  const safeUser     = (username||"gravity").replace(/[^a-zA-Z0-9_-]/g,"");
  const safeTz       = (timezone||"Europe/Paris").replace(/[^a-zA-Z0-9/_-]/g,"");
  try { fs.writeFileSync("/var/log/gravity-install.log",""); } catch {}
  installStatus = { running:true, step:0, stepName:"Demarrage...", progress:0, done:false, error:null };
  res.json({ok:true});
  const env = { ...process.env, TERM:"xterm", DEBIAN_FRONTEND:"noninteractive", LANG:"C" };
  const child = require("child_process").spawn(
    "/usr/local/bin/gravity-install",
    ["--disk", safeDisk, "--hostname", safeHostname, "--user", safeUser, "--password", password, "--tz", safeTz],
    { env, detached:true, stdio:["ignore","pipe","pipe"] }
  );
  const logStream = fs.createWriteStream("/var/log/gravity-install.log");
  child.stdout.on("data", d => {
    logStream.write(d);
    const line = d.toString();
    // Parser les marqueurs de progression
    if (line.includes("STEP:")) {
      const m = line.match(/STEP:(\d+):(\d+):(.*)/);
      if (m) installStatus = { ...installStatus, step:parseInt(m[1]), stepName:m[3].trim(), progress:parseInt(m[2]) };
    }
    if (line.includes("DONE:OK")) installStatus = { ...installStatus, done:true, running:false, progress:100, stepName:"Installation terminee!" };
    if (line.includes("DONE:ERROR")) { const e=line.split("DONE:ERROR:")[1]||"Erreur"; installStatus = { ...installStatus, done:true, running:false, error:e.trim() }; }
  });
  child.stderr.on("data", d => logStream.write(d));
  child.on("close", code => { if(!installStatus.done) installStatus = { ...installStatus, running:false, done:true, error: code!==0?"Code erreur: "+code:null }; logStream.end(); });
  child.unref();
});

app.get("/api/install/logs", liveOnly, (req,res) => {
  try { res.json({log:fs.readFileSync("/var/log/gravity-install.log","utf8")}); }
  catch { res.json({log:""}); }
});

app.post("/api/install/reboot", liveOnly, (req,res) => {
  res.json({ok:true});
  setTimeout(() => exec("systemctl reboot"), 2000);
});

// ══════════════════════════════════════════════════════════════════════════════
//  STOCKAGE — Disques, Volumes (façon ZimaOS : Volume 1 = disque système, disques
//  ajoutés = nouveaux volumes), RAID logiciel (mdadm)
// ══════════════════════════════════════════════════════════════════════════════
app.get("/api/disks",  auth, async (req,res) => { const [b,f]=await Promise.all([si.blockDevices(),getFsSizeCached()]); res.json({devices:b,filesystems:f}); });
app.get("/api/mdstat", auth, async (req,res) => { try{const{stdout}=await execAsync("cat /proc/mdstat");res.json({raw:stdout});}catch{res.json({raw:""}); } });

const VOL_ROOT = "/srv/volumes";
const SYSTEM_VOLUME_DIR = "volume1";
const SHARED_GROUP = "gravity-share";
const BROWSE_ROOTS = [VOL_ROOT, "/srv/shares", "/var/lib/libvirt/images"];
// "Volume 1 (système)" — dossier partagé entre tous les utilisateurs NAS
// (Documents/Images/ISO/Téléchargements), sur le disque système, au même
// endroit que les volumes ajoutés (VOL_ROOT) plutôt que dans le dossier
// personnel d'un seul utilisateur (qui n'était pas partagé entre comptes).
function volume1Path(){ return path.join(VOL_ROOT, SYSTEM_VOLUME_DIR); }
function isoDir(){ return path.join(volume1Path(), "ISO"); }
// Groupe partagé donnant accès en lecture/écriture à Volume 1 à tous les
// comptes NAS — créé une fois (idempotent), chaque utilisateur y est ajouté
// à sa création (voir /api/users et /api/wizard/complete).
async function ensureSharedGroup(){
  await execAsync(`groupadd -f ${sh(SHARED_GROUP)}`).catch(()=>{});
}
function isPathAllowed(p){
  const resolved = path.resolve(p);
  // VOL_ROOT couvre déjà volume1Path() (sous-dossier de VOL_ROOT)
  return BROWSE_ROOTS.some(root => resolved===root || resolved.startsWith(root+path.sep));
}
// Restriction dédiée à l'app Fichiers : uniquement les volumes NAS (Volume 1
// partagé + volumes créés + partage système) — jamais /var/lib/libvirt/images
// ni le reste du système, contrairement à isPathAllowed() (plus large, pour
// les sélecteurs de fichiers VM/Docker). Le vrai dossier personnel Linux de
// chaque utilisateur n'est volontairement plus accessible ici : les fichiers
// doivent vivre dans Volume 1 (partagé) pour être visibles par tous les
// comptes, pas isolés dans le /home d'un seul utilisateur.
async function filesPathAllowed(p){
  const resolved = path.resolve(p);
  // Volumes NAS + périphériques externes montés (clé USB, disque USB...) +
  // partage système — mêmes racines que les sélecteurs de fichiers
  // (browseRoots()), pour que l'app Fichiers puisse naviguer dans les
  // périphériques externes comme dans un dossier normal.
  const roots = [...(await browseRoots()), "/srv/shares"];
  return roots.some(root => resolved===root || resolved.startsWith(root+path.sep));
}

// Racines autorisées pour tous les boutons "Parcourir" du NAS (sélecteur ISO/
// disque VM, destination et dossiers de sauvegarde, etc.) — alignées sur la
// même restriction que l'app Fichiers : uniquement les volumes (Volume 1
// partagé + volumes créés), et les périphériques connectés (clés USB
// montées). Jamais /srv/shares ni /var/lib/libvirt/images : ces boutons ne
// servent qu'à choisir un emplacement dans l'espace utilisateur, pas à
// explorer le système.
async function browseRoots(){
  const roots = [VOL_ROOT];
  try {
    const flat = lsblkFlat(await lsblkTree());
    for (const d of flat) if (d.tran==="usb" && d.mountpoint && !roots.includes(d.mountpoint)) roots.push(d.mountpoint);
  } catch {}
  return roots;
}
function pathUnderRoots(p, roots){
  const resolved = path.resolve(p);
  return roots.some(root => resolved===root || resolved.startsWith(root+path.sep));
}

// Navigateur de dossiers (ISO/disque VM, destination et contenu de sauvegarde,
// volume Docker...) — ne liste que les dossiers (on choisit un emplacement,
// pas un fichier, sauf si ?files=1)
app.get("/api/storage/browse", auth, async(req,res)=>{
  const roots = await browseRoots();
  // Par défaut, ouvre sur la liste des volumes (VOL_ROOT) plutôt que de
  // plonger directement dans Volume 1 — l'utilisateur doit pouvoir choisir
  // parmi tous les volumes, pas seulement le système.
  const p = req.query.path || VOL_ROOT;
  if (!pathUnderRoots(p, roots)) return res.status(400).json({error:"Chemin non autorisé"});
  try {
    if (!fs.existsSync(p)) return res.status(404).json({error:"Dossier introuvable"});
    const all = fs.readdirSync(p, {withFileTypes:true});
    const entries = all.filter(e=>e.isDirectory()).map(e=>e.name).sort((a,b)=>a.localeCompare(b));
    const parent = roots.includes(path.resolve(p)) ? null : path.dirname(p);
    const out = { path:p, parent, roots, entries };
    // Optionnel : lister aussi les fichiers (utilisé par l'import de disque VM)
    if (req.query.files) {
      out.files = all.filter(e=>e.isFile()).map(e=>e.name).sort((a,b)=>a.localeCompare(b));
    }
    res.json(out);
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/storage/browse/mkdir", auth, async(req,res)=>{
  const { path:p, name } = req.body;
  if (!p || !name || !/^[a-zA-Z0-9._ -]+$/.test(name)) return res.status(400).json({error:"Nom de dossier invalide"});
  const roots = await browseRoots();
  if (!pathUnderRoots(p, roots)) return res.status(400).json({error:"Chemin non autorisé"});
  try {
    const dest = path.join(p, name);
    if (!pathUnderRoots(dest, roots)) return res.status(400).json({error:"Chemin non autorisé"});
    fs.mkdirSync(dest, {recursive:true});
    res.json({ok:true, path:dest});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  FICHIERS — explorateur (raccourcis, listing réel, favoris)
// ══════════════════════════════════════════════════════════════════════════════
function fileKind(name, isDir){
  if (isDir) return "Dossier";
  const ext = path.extname(name).slice(1).toLowerCase();
  const KIND_MAP = {
    pdf:"PDF", doc:"Word", docx:"Word", odt:"Texte",
    xls:"Excel", xlsx:"Excel", ods:"Tableur",
    ppt:"PowerPoint", pptx:"PowerPoint",
    jpg:"Image", jpeg:"Image", png:"Image", gif:"Image", webp:"Image", svg:"Image", bmp:"Image",
    mp3:"Audio", wav:"Audio", flac:"Audio", ogg:"Audio",
    mp4:"Vidéo", mkv:"Vidéo", avi:"Vidéo", mov:"Vidéo", webm:"Vidéo",
    zip:"Archive", tar:"Archive", gz:"Archive", "7z":"Archive", rar:"Archive",
    txt:"Texte", md:"Texte",
    iso:"Image disque", qcow2:"Disque virtuel", vdi:"Disque virtuel", vmdk:"Disque virtuel",
  };
  return KIND_MAP[ext] || (ext ? ext.toUpperCase() : "Fichier");
}

// Raccourcis façon ZimaOS : Accueil (Volume 1, partagé entre tous les
// utilisateurs NAS — plus le dossier personnel Linux d'un seul utilisateur),
// Images/Documents/Téléchargements/ISO créés dedans s'ils n'existent pas
// encore. ISO est un vrai sous-dossier de Volume 1 (~/ISO n'existe plus ici),
// c'est aussi ce dossier que pointent le sélecteur d'ISO et l'envoi d'ISO du
// wizard VM (voir isoDir() et le multer de /api/vms/upload plus bas)
app.get("/api/files/shortcuts", auth, async (req,res)=>{
  try {
    const home = volume1Path();
    const dirs = {
      home,
      images: path.join(home,"Images"),
      documents: path.join(home,"Documents"),
      downloads: path.join(home,"Téléchargements"),
      iso: isoDir(),
      // Dossier listant tous les volumes (Volume 1 + volumes créés) — point
      // de départ des sélecteurs de fichiers/dossiers (import de disque VM,
      // destination de sauvegarde...) plutôt que de plonger directement
      // dans Volume 1
      volumesRoot: VOL_ROOT,
    };
    for (const d of Object.values(dirs)) fs.mkdirSync(d,{recursive:true, mode:0o2775});
    // Partagé entre tous les comptes NAS (groupe gravity-share + setgid, tout
    // nouveau fichier/dossier hérite du groupe) plutôt que réservé à un
    // utilisateur — ne refait le chgrp/chmod récursif que si nécessaire (pas
    // à chaque ouverture de l'app Fichiers)
    const { stdout: currentGroup } = await execAsync(`stat -c %G ${sh(home)}`).catch(()=>({stdout:""}));
    if (currentGroup.trim() !== SHARED_GROUP) {
      await ensureSharedGroup();
      await execAsync(`chgrp -R ${sh(SHARED_GROUP)} ${sh(home)} && chmod -R 2775 ${sh(home)}`).catch(()=>{});
    }
    res.json(dirs);
  } catch(e){ res.status(500).json({error:e.message}); }
});

// Listing réel d'un dossier (nom, type, taille, date de modification, type
// de fichier) — utilisé par la vue principale de l'app Fichiers. Restreint à
// filesPathAllowed (volumes uniquement) : l'app Fichiers ne doit pas pouvoir
// naviguer ailleurs sur le système, contrairement aux sélecteurs VM/Docker.
app.get("/api/files/list", auth, async (req,res)=>{
  const p = req.query.path || volume1Path();
  if (!(await filesPathAllowed(p))) return res.status(400).json({error:"Chemin non autorisé"});
  try {
    if (!fs.existsSync(p)) return res.status(404).json({error:"Dossier introuvable"});
    if (!fs.statSync(p).isDirectory()) return res.status(400).json({error:"Ce n'est pas un dossier"});
    const entries = fs.readdirSync(p)
      .filter(n=>!n.startsWith("."))
      .map(n=>{
        try {
          const full = path.join(p,n);
          const s = fs.statSync(full);
          return {
            name:n, type: s.isDirectory()?"folder":"file",
            size: s.isDirectory()?null:s.size,
            modified: s.mtime.toISOString(),
            kind: fileKind(n, s.isDirectory()),
          };
        } catch { return null; }
      })
      .filter(Boolean)
      .sort((a,b)=> a.type===b.type ? a.name.localeCompare(b.name) : (a.type==="folder"?-1:1));
    res.json({ path:p, entries });
  } catch(e){ res.status(500).json({error:e.message}); }
});

// Périphériques externes montés (clé USB, disque dur USB...) — section
// "Périphériques externes" de l'app Fichiers, sous "Disques". Un
// périphérique n'apparaît que s'il est réellement monté (mountpoint via
// lsblk) ; navigable ensuite comme un dossier normal via /api/files/list
// (filesPathAllowed autorise déjà ces points de montage via browseRoots()).
app.get("/api/files/external", auth, async(req,res)=>{
  try {
    const flat = lsblkFlat(await lsblkTree());
    const devices = [];
    for (const d of flat) {
      if (d.tran!=="usb" || !d.mountpoint) continue;
      const { stdout } = await execLimited(`df -B1 --output=size,used ${sh(d.mountpoint)} 2>/dev/null | tail -n1`).catch(()=>({stdout:"0 0"}));
      const [sz,us] = stdout.trim().split(/\s+/);
      devices.push({
        name: d.model?.trim() || d.name,
        path: d.mountpoint,
        size: Number(sz)||Number(d.size)||0,
        used: Number(us)||0,
      });
    }
    res.json(devices);
  } catch(e){ res.status(500).json({error:e.message}); }
});

// Raccourcis épinglés (dossiers "favoris" de l'app Fichiers) — partagés (un
// seul compte WebUI pour l'instant, pas de notion multi-utilisateur),
// persistés pour survivre à un redémarrage. Pré-remplis au premier accès
// avec les dossiers par défaut de Volume 1 (Images/Documents/ISO/
// Téléchargements) ; "Accueil" n'en fait pas partie — permanent, non
// désépinglable, géré côté frontend (vue Volumes).
const FILES_PINNED = `${CFG}/files-pinned.json`;
function loadPinned(){
  try { return JSON.parse(fs.readFileSync(FILES_PINNED,"utf8")); }
  catch {
    const home = volume1Path();
    const defaults = [
      { path: path.join(home,"Images"), name:"Images" },
      { path: path.join(home,"Documents"), name:"Documents" },
      { path: path.join(home,"Téléchargements"), name:"Téléchargements" },
      { path: isoDir(), name:"ISO" },
    ];
    savePinned(defaults);
    return defaults;
  }
}
function savePinned(list){ fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(FILES_PINNED, JSON.stringify(list,null,2)); }

app.get("/api/files/pinned", auth, (req,res)=> res.json(loadPinned()));
app.post("/api/files/pinned", auth, async (req,res)=>{
  const { path:p } = req.body;
  if (!p || !(await filesPathAllowed(p))) return res.status(400).json({error:"Chemin non autorisé"});
  const list = loadPinned();
  if (!list.some(f=>f.path===p)) { list.push({ path:p, name: path.basename(p) || p }); savePinned(list); }
  res.json({ok:true});
});
app.delete("/api/files/pinned", auth, (req,res)=>{
  const p = req.query.path;
  savePinned(loadPinned().filter(f=>f.path!==p));
  res.json({ok:true});
});

// ── Opérations sur fichiers (créer, renommer, supprimer, déplacer, copier) ──
// Toutes restreintes à filesPathAllowed — jamais en dehors de home/volumes
app.post("/api/files/mkdir", auth, async (req,res)=>{
  const { path:p, name } = req.body;
  if (!name || !/^[^/\\]+$/.test(name) || name==="." || name==="..") return res.status(400).json({error:"Nom de dossier invalide"});
  if (!(await filesPathAllowed(p))) return res.status(400).json({error:"Chemin non autorisé"});
  try {
    const dest = path.join(p, name);
    if (!(await filesPathAllowed(dest))) return res.status(400).json({error:"Chemin non autorisé"});
    if (fs.existsSync(dest)) return res.status(400).json({error:"Un élément du même nom existe déjà"});
    fs.mkdirSync(dest, {recursive:true});
    res.json({ok:true, path:dest});
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/files/rename", auth, async (req,res)=>{
  const { path:p, name } = req.body;
  if (!name || !/^[^/\\]+$/.test(name) || name==="." || name==="..") return res.status(400).json({error:"Nom invalide"});
  if (!(await filesPathAllowed(p))) return res.status(400).json({error:"Chemin non autorisé"});
  try {
    if (!fs.existsSync(p)) return res.status(404).json({error:"Élément introuvable"});
    const dest = path.join(path.dirname(p), name);
    if (!(await filesPathAllowed(dest))) return res.status(400).json({error:"Chemin non autorisé"});
    if (fs.existsSync(dest)) return res.status(400).json({error:"Un élément du même nom existe déjà"});
    fs.renameSync(p, dest);
    res.json({ok:true, path:dest});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Lecture/écriture texte — app "Éditeur" (ouverte depuis "Ouvrir avec" du
// menu contextuel Fichiers sur un fichier texte). Plafond de taille pour ne
// pas charger un gros binaire par erreur en mémoire comme texte.
const EDITOR_MAX_SIZE = 5 * 1024 * 1024;
app.get("/api/files/read", auth, async (req,res)=>{
  const p = req.query.path;
  if (!(await filesPathAllowed(p))) return res.status(400).json({error:"Chemin non autorisé"});
  try {
    if (!fs.existsSync(p)) return res.status(404).json({error:"Fichier introuvable"});
    const st = fs.statSync(p);
    if (!st.isFile()) return res.status(400).json({error:"Ce n'est pas un fichier"});
    if (st.size > EDITOR_MAX_SIZE) return res.status(413).json({error:"Fichier trop volumineux pour l'éditeur (max 5 Mo)"});
    res.json({ path: p, content: fs.readFileSync(p, "utf8") });
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.put("/api/files/write", auth, async (req,res)=>{
  const { path:p, content } = req.body;
  if (typeof content !== "string") return res.status(400).json({error:"Contenu requis"});
  if (!(await filesPathAllowed(p))) return res.status(400).json({error:"Chemin non autorisé"});
  try {
    if (Buffer.byteLength(content, "utf8") > EDITOR_MAX_SIZE) return res.status(413).json({error:"Fichier trop volumineux pour l'éditeur (max 5 Mo)"});
    if (fs.existsSync(p) && fs.statSync(p).isDirectory()) return res.status(400).json({error:"Ce n'est pas un fichier"});
    fs.writeFileSync(p, content, "utf8");
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Taille totale d'un dossier, calculée à la demande (clic droit > "Calculer
// la taille") — jamais dans /list, trop coûteux sur de gros dossiers.
// "du -sb" ne suit pas les liens symboliques (pas de boucle) et compte les
// octets réels des fichiers ; -x reste sur le même système de fichiers.
app.get("/api/files/size", auth, async (req,res)=>{
  const p = req.query.path;
  if (!(await filesPathAllowed(p))) return res.status(400).json({error:"Chemin non autorisé"});
  try {
    if (!fs.existsSync(p)) return res.status(404).json({error:"Élément introuvable"});
    const out = await new Promise((resolve, reject) => {
      // du renvoie un code ≠ 0 dès qu'un sous-dossier est illisible tout en
      // donnant un total exploitable : on garde la sortie dans ce cas
      execFile("du", ["-sbx", "--", p], { timeout: 10*60*1000, maxBuffer: 1024*1024 }, (err, stdout) => {
        const n = parseInt(String(stdout||"").split(/\s/)[0], 10);
        if (Number.isFinite(n)) resolve(n); else reject(err || new Error("Calcul impossible"));
      });
    });
    res.json({ size: out });
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.delete("/api/files/item", auth, async (req,res)=>{
  const p = req.query.path;
  if (!(await filesPathAllowed(p))) return res.status(400).json({error:"Chemin non autorisé"});
  try {
    if (!fs.existsSync(p)) return res.status(404).json({error:"Élément introuvable"});
    fs.rmSync(p, { recursive:true, force:true });
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// ── Transferts de fichiers suivis (déplacement/copie internes) ──────────────
// fs.renameSync/fs.cpSync sont tout-ou-rien (bloquants, aucune progression
// possible) — remplacés ici par une copie en flux qui accumule les octets
// transférés dans un registre partagé, interrogeable en direct par l'icône
// de suivi de la barre du haut (demande explicite de l'utilisateur, façon
// Synology). Un déplacement sur le même volume reste un simple renommage
// (quasi instantané, pas de vraie progression possible) mais est quand même
// enregistré ici pour apparaître dans le panneau, comme demandé.
const transfers = new Map();
const TRANSFER_TTL_MS = 5 * 60 * 1000; // reste visible ("Terminé récemment") 5 min après la fin
function newTransfer(name, kind, fromLabel, toLabel) {
  const id = crypto.randomBytes(8).toString("hex");
  const t = { id, name, kind, fromLabel, toLabel, totalBytes: 0, bytesDone: 0, state: "active", error: null, startedAt: Date.now(), _cancelled: false, _streams: null };
  transfers.set(id, t);
  return t;
}
function finishTransfer(t, state, error) {
  t.state = state;
  t.error = error || null;
  t._streams = null;
  setTimeout(() => transfers.delete(t.id), TRANSFER_TTL_MS).unref();
}
async function dirSize(p) {
  const st = await fs.promises.stat(p);
  if (!st.isDirectory()) return st.size;
  let total = 0;
  for (const entry of await fs.promises.readdir(p, { withFileTypes: true })) {
    total += await dirSize(path.join(p, entry.name));
  }
  return total;
}
// Copie récursive en flux (fichier par fichier) avec suivi d'octets cumulés
// dans `t.bytesDone` — permet une vraie barre de progression, contrairement
// à fs.cpSync qui ne rend la main qu'une fois tout copié.
async function streamCopyTree(src, dest, t) {
  if (t._cancelled) throw Object.assign(new Error("Transfert annulé"), { cancelled: true });
  const st = await fs.promises.stat(src);
  if (st.isDirectory()) {
    await fs.promises.mkdir(dest, { recursive: true });
    for (const entry of await fs.promises.readdir(src, { withFileTypes: true })) {
      await streamCopyTree(path.join(src, entry.name), path.join(dest, entry.name), t);
    }
    return;
  }
  await new Promise((resolve, reject) => {
    if (t._cancelled) return reject(Object.assign(new Error("Transfert annulé"), { cancelled: true }));
    const rs = fs.createReadStream(src);
    const ws = fs.createWriteStream(dest);
    t._streams = { rs, ws };
    rs.on("data", (chunk) => { t.bytesDone += chunk.length; });
    rs.on("error", reject);
    ws.on("error", reject);
    ws.on("finish", resolve);
    rs.pipe(ws);
  });
}
app.get("/api/files/transfers", auth, (req, res) => {
  res.json([...transfers.values()].map(t => ({
    id: t.id, name: t.name, kind: t.kind, fromLabel: t.fromLabel, toLabel: t.toLabel,
    totalBytes: t.totalBytes, bytesDone: t.bytesDone, state: t.state, error: t.error, startedAt: t.startedAt,
  })).sort((a, b) => b.startedAt - a.startedAt));
});
app.post("/api/files/transfers/:id/cancel", auth, (req, res) => {
  const t = transfers.get(req.params.id);
  if (!t) return res.status(404).json({ error: "Transfert introuvable" });
  if (t.state !== "active") return res.json({ ok: true });
  t._cancelled = true;
  t._streams?.rs?.destroy();
  t._streams?.ws?.destroy();
  t._abort?.abort();
  res.json({ ok: true });
});
app.post("/api/files/move", auth, async (req,res)=>{
  const { from, toDir } = req.body;
  if (!(await filesPathAllowed(from)) || !(await filesPathAllowed(toDir))) return res.status(400).json({error:"Chemin non autorisé"});
  if (!fs.existsSync(from)) return res.status(404).json({error:"Élément introuvable"});
  const dest = path.join(toDir, path.basename(from));
  if (!(await filesPathAllowed(dest))) return res.status(400).json({error:"Chemin non autorisé"});
  if (path.resolve(dest)===path.resolve(from)) return res.status(400).json({error:"Destination identique à la source"});
  if (fs.existsSync(dest)) return res.status(400).json({error:"Un élément du même nom existe déjà dans le dossier de destination"});

  const t = newTransfer(path.basename(from), "move", from, toDir);
  res.json({ ok:true, path:dest, transferId:t.id });
  (async () => {
    try {
      const st = await fs.promises.stat(from);
      t.totalBytes = st.isDirectory() ? await dirSize(from) : st.size;
      // "from" et "toDir" peuvent être sur des volumes/disques différents —
      // renameSync échoue alors avec EXDEV, il faut copier puis effacer la source
      try {
        fs.renameSync(from, dest);
        t.bytesDone = t.totalBytes;
      } catch (e) {
        if (e.code !== "EXDEV") throw e;
        await streamCopyTree(from, dest, t);
        await fs.promises.rm(from, { recursive:true, force:true });
      }
      finishTransfer(t, "done");
    } catch (e) {
      fs.promises.rm(dest, { recursive:true, force:true }).catch(()=>{});
      finishTransfer(t, t._cancelled ? "cancelled" : "error", e.message);
    }
  })();
});
app.post("/api/files/copy", auth, async (req,res)=>{
  const { from, toDir } = req.body;
  if (!(await filesPathAllowed(from)) || !(await filesPathAllowed(toDir))) return res.status(400).json({error:"Chemin non autorisé"});
  if (!fs.existsSync(from)) return res.status(404).json({error:"Élément introuvable"});
  const base = path.basename(from);
  const ext = path.extname(base);
  const stem = ext ? base.slice(0, -ext.length) : base;
  let dest = path.join(toDir, base);
  let n = 1;
  while (fs.existsSync(dest)) { dest = path.join(toDir, `${stem} (copie${n>1?" "+n:""})${ext}`); n++; }
  if (!(await filesPathAllowed(dest))) return res.status(400).json({error:"Chemin non autorisé"});

  const t = newTransfer(base, "copy", from, toDir);
  res.json({ ok:true, path:dest, transferId:t.id });
  (async () => {
    try {
      const st = await fs.promises.stat(from);
      t.totalBytes = st.isDirectory() ? await dirSize(from) : st.size;
      await streamCopyTree(from, dest, t);
      finishTransfer(t, "done");
    } catch (e) {
      fs.promises.rm(dest, { recursive:true, force:true }).catch(()=>{});
      finishTransfer(t, t._cancelled ? "cancelled" : "error", e.message);
    }
  })();
});
// Upload dans l'app Fichiers : destination = n'importe quel dossier autorisé
// (contrairement à /api/vms/upload dont la destination est fixe). On upload
// d'abord dans un dossier temporaire puis on déplace, pour ne pas dépendre de
// l'ordre d'arrivée des champs du formulaire multipart.
if (multer) {
  const uploadTmpDir = "/tmp/gravity-files-upload";
  fs.mkdirSync(uploadTmpDir, {recursive:true});
  const uploadToTmp = multer({ dest: uploadTmpDir, limits: { fileSize: 20 * 1024 * 1024 * 1024 } });
  app.post("/api/files/upload", auth, uploadToTmp.single("file"), async (req,res)=>{
    if (!req.file) return res.status(400).json({error:"Aucun fichier reçu"});
    const dir = req.body.dir;
    if (!dir || !(await filesPathAllowed(dir))) { fs.unlink(req.file.path, ()=>{}); return res.status(400).json({error:"Dossier non autorisé"}); }
    try {
      // relPath (optionnel) : chemin relatif à "dir" pour un fichier issu
      // d'un dossier glissé-déposé (webkitGetAsEntry côté navigateur) —
      // recrée la même arborescence de sous-dossiers sur le NAS plutôt que
      // de tout déposer à plat dans "dir". Chaque segment est assaini
      // indépendamment (mêmes caractères autorisés qu'un nom de fichier) et
      // "."/".." filtrés, pour empêcher toute évasion du dossier cible.
      const rawRel = String(req.body.relPath || "").replace(/\\/g,"/");
      const segments = rawRel.split("/").filter(Boolean).map(s=>s.replace(/[^a-zA-Z0-9._ -]/g,"_")).filter(s=>s!=="."&&s!=="..");
      const safeName = segments.length ? segments.pop() : req.file.originalname.replace(/[^a-zA-Z0-9._ -]/g,"_");
      const destDir = segments.length ? path.join(dir, ...segments) : dir;
      if (!(await filesPathAllowed(destDir))) { fs.unlink(req.file.path, ()=>{}); return res.status(400).json({error:"Chemin non autorisé"}); }
      fs.mkdirSync(destDir, {recursive:true});
      const dest = path.join(destDir, safeName);
      // /tmp peut être un montage différent (tmpfs) de la destination (volume
      // NAS) — renameSync échoue alors avec EXDEV, il faut copier puis effacer
      try { fs.renameSync(req.file.path, dest); }
      catch(e){ if(e.code==="EXDEV"){ fs.copyFileSync(req.file.path, dest); fs.unlinkSync(req.file.path); } else throw e; }
      res.json({ok:true, name:path.basename(dest), path:dest, size:req.file.size});
    } catch(e){ res.status(500).json({error:e.message}); }
  });
} else {
  app.post("/api/files/upload", auth, (req,res)=> res.status(500).json({error:"Module d'upload indisponible — relancez 'Mettre à jour' pour l'installer"}) );
}

async function lsblkTree(){
  const {stdout} = await execAsync("lsblk -J -b -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,MODEL,TRAN,PATH,SERIAL,ROTA 2>/dev/null").catch(()=>({stdout:'{"blockdevices":[]}'}));
  return JSON.parse(stdout).blockdevices || [];
}
// SSD vs HDD ne se déduit PAS du protocole (TRAN peut être "sata" pour un
// SSD SATA comme pour un HDD SATA) mais du drapeau "rotationnel" du noyau
// (/sys/block/<dev>/queue/rotational, exposé par lsblk en colonne ROTA) —
// 0 = SSD/NVMe (pas de pièces mobiles), 1 = HDD. lsblk -J le rend en
// booléen JSON, d'où la comparaison sur true/false en plus de "0"/"1" par
// robustesse. Corrige un bug réel : tout disque était affiché "HDD" par
// défaut (y compris un SSD SATA et un SSD NVMe sur du matériel réel).
function diskMediaType(rota){
  if (rota===true || rota==="1" || rota===1) return "HDD";
  if (rota===false || rota==="0" || rota===0) return "SSD";
  return null;
}
function lsblkFlat(tree){ const flat=[]; (function walk(nodes){for(const n of nodes){flat.push(n);if(n.children)walk(n.children);}})(tree); return flat; }

// Disques/partitions "libres" : pas de fs, pas montés, aucune partition-enfant montée,
// pas déjà membre d'un RAID — utilisables pour créer un volume ou un RAID.
app.get("/api/storage/available-disks", auth, async(req,res)=>{
  try {
    const flat = lsblkFlat(await lsblkTree());
    const free = flat.filter(n =>
      (n.type==="disk"||n.type==="part"||/^raid/.test(n.type||"")) &&
      !n.mountpoint &&
      n.fstype!=="linux_raid_member" &&
      (!n.children || n.children.every(c=>!c.mountpoint))
    );
    res.json(free.map(d=>({ path:d.path||("/dev/"+d.name), name:d.name, size:Number(d.size)||0, model:(d.model||"").trim() || (/^raid/.test(d.type||"") ? `RAID${d.type.replace("raid","")}` : ""), tran:d.tran||"", type:d.type })));
  } catch(e){ res.status(500).json({error:e.message}); }
});

// État S.M.A.R.T. réel d'un disque via smartmontools (déjà inclus dans le
// paquet de l'ISO GravityOS). Pas de simulation : si smartctl est absent ou
// que le disque ne supporte pas SMART (courant sur les disques virtuels de
// certains hyperviseurs), on renvoie explicitement "indisponible" plutôt que
// d'inventer un statut.
let smartctlAvailable = null; // mis en cache après la 1ère vérification
async function hasSmartctl(){
  if (smartctlAvailable === null) {
    smartctlAvailable = await execAsync("command -v smartctl").then(()=>true).catch(()=>false);
  }
  return smartctlAvailable;
}
async function getSmartStatus(devicePath){
  if (!(await hasSmartctl())) return { available:false, healthy:null, reason:"smartctl non installé" };
  let stdout;
  try { ({stdout} = await execAsync(`smartctl -H -j ${sh(devicePath)} 2>&1`)); }
  catch(e){ stdout = e.stdout || ""; }
  try {
    const data = JSON.parse(stdout);
    if (data.smart_status && typeof data.smart_status.passed === "boolean") {
      return { available:true, healthy:data.smart_status.passed, reason:null };
    }
    return { available:false, healthy:null, reason:"SMART non supporté par ce disque" };
  } catch { return { available:false, healthy:null, reason:"Lecture SMART impossible" }; }
}

// Vue "matériel" des disques (onglet Disque) — un disque physique par
// entrée avec ses partitions réelles (via lsblk), utilisé pour afficher
// modèle/numéro de série/protocole/statut et distinguer interne/externe
// (tran==="usb"). Complémentaire de /api/storage/volumes (vue "volume NAS").
app.get("/api/storage/disks", auth, async(req,res)=>{
  try {
    const tree = await lsblkTree();
    const rootSrc = (await execAsync("findmnt -n -o SOURCE / 2>/dev/null").catch(()=>({stdout:""}))).stdout.trim();
    const volumes = await getVolumesList().catch(()=>[]);
    const physicalDisks = tree.filter(d=>d.type==="disk");
    const smartByPath = {};
    await Promise.all(physicalDisks.map(async d=>{
      const p = d.path || ("/dev/"+d.name);
      smartByPath[p] = await getSmartStatus(p);
    }));
    const disks = physicalDisks.map(d=>{
      let parts = (d.children||[]).filter(c=>c.type==="part").map(c=>({
        name: c.name, path: c.path || ("/dev/"+c.name), size: Number(c.size)||0,
        fstype: c.fstype || null, mountpoint: c.mountpoint || null,
      }));
      // Un disque créé comme volume GravityOS (mkfs directement sur le
      // périphérique entier, voir POST /api/storage/volumes) n'a aucune
      // table de partitions — sans ça, "Disque" n'affichait aucun détail de
      // système de fichiers pour ces disques, contrairement au disque
      // système qui, lui, est partitionné (signalé par un utilisateur réel).
      // On synthétise une entrée "partition" représentant le disque entier
      // dans ce cas, réutilisant le même affichage.
      if (parts.length === 0 && d.fstype) {
        parts = [{ name: d.name, path: d.path || ("/dev/"+d.name), size: Number(d.size)||0, fstype: d.fstype||null, mountpoint: d.mountpoint||null }];
      }
      const devPath = d.path || ("/dev/"+d.name);
      const allMounts = [d.mountpoint, ...parts.map(p=>p.mountpoint)].filter(Boolean);
      const isSystem = allMounts.includes("/") || rootSrc.startsWith(devPath);
      const matchedVolume = volumes.find(v => typeof v.device==="string" && v.device.startsWith(devPath));
      return {
        name: d.name, path: devPath, size: Number(d.size)||0,
        model: (d.model||"").trim() || "—",
        serial: d.serial || "—",
        tran: (d.tran||"").toUpperCase() || "—",
        media: diskMediaType(d.rota),
        external: d.tran === "usb",
        isSystem,
        volumeName: matchedVolume ? matchedVolume.label : null,
        partitions: parts,
        smart: smartByPath[devPath] || { available:false, healthy:null, reason:"Lecture SMART impossible" },
      };
    });
    res.json(disks);
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Relance une vérification S.M.A.R.T. à la demande pour un seul disque
// (bouton "Vérifier" de l'onglet Disque) — même fonction que celle
// utilisée dans la liste, mais interrogée à la volée sans attendre le
// prochain chargement de la page.
app.get("/api/storage/disks/:name/smart", auth, async(req,res)=>{
  const name = req.params.name.replace(/[^a-zA-Z0-9]/g,"");
  if (!name) return res.status(400).json({error:"Disque invalide"});
  try { res.json(await getSmartStatus("/dev/"+name)); }
  catch(e){ res.status(500).json({error:e.message}); }
});

// ── Volumes ───────────────────────────────────────────────────────────────────
// Le nom de dossier/point de montage d'un volume doit rester "sûr" pour le
// shell et fstab (pas d'espaces ni de caractères spéciaux), mais l'utilisateur
// doit pouvoir donner un nom d'affichage libre avec espaces/accents/ponctuation
// (demande explicite — jusqu'ici le nom technique ÉTAIT le nom affiché, donc
// aucun espace toléré). On sépare les deux : `name` reste l'identifiant
// technique (slug, utilisé pour le point de montage et les routes API), un
// fichier séparé stocke le libellé d'affichage par slug.
const VOLUME_LABELS_FILE = `${CFG}/volume-labels.json`;
function loadVolumeLabels(){ try{ return JSON.parse(fs.readFileSync(VOLUME_LABELS_FILE,"utf8")); } catch { return {}; } }
function saveVolumeLabel(slug, label){
  const all = loadVolumeLabels();
  all[slug] = label;
  fs.mkdirSync(CFG,{recursive:true});
  fs.writeFileSync(VOLUME_LABELS_FILE, JSON.stringify(all,null,2));
}
function deleteVolumeLabel(slug){
  const all = loadVolumeLabels();
  if (Object.prototype.hasOwnProperty.call(all, slug)) {
    delete all[slug];
    fs.mkdirSync(CFG,{recursive:true});
    fs.writeFileSync(VOLUME_LABELS_FILE, JSON.stringify(all,null,2));
  }
}
function slugifyVolumeName(raw){
  let s = String(raw).normalize("NFD").replace(/[̀-ͯ]/g,""); // accents
  s = s.toLowerCase().trim().replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"");
  return s || "volume";
}

async function getVolumesList(){
  fs.mkdirSync(VOL_ROOT,{recursive:true});
  const {stdout:rootSrc} = await execAsync("findmnt -n -o SOURCE /").catch(()=>({stdout:"—"}));
  const {stdout:rootDf}  = await execLimited("df -B1 --output=size,used / 2>/dev/null | tail -n1").catch(()=>({stdout:"0 0"}));
  const [rsz,rus] = rootDf.trim().split(/\s+/);
  // Volume 1 = le disque système, représenté par son dossier partagé dans
  // VOL_ROOT (pas /srv/shares — les stats ci-dessus viennent déjà du point
  // de montage racine, donc son chemin doit correspondre puisque VOL_ROOT
  // est lui-même sur la partition racine tant qu'aucun disque dédié n'y est
  // monté séparément)
  fs.mkdirSync(volume1Path(),{recursive:true, mode:0o2775});
  const labels = loadVolumeLabels();
  const volumes = [{ name:"Volume 1 (système)", label:"Volume 1 (système)", path:volume1Path(), device:rootSrc.trim()||"—", size:Number(rsz)||0, used:Number(rus)||0, system:true }];
  const volRootDev = fs.statSync(VOL_ROOT).dev;
  for (const name of fs.readdirSync(VOL_ROOT)) {
    if (name === SYSTEM_VOLUME_DIR) continue; // déjà listé ci-dessus comme "Volume 1 (système)"
    const p = path.join(VOL_ROOT, name);
    if (!fs.statSync(p).isDirectory()) continue;
    // Un dossier resté sur place sans être un vrai point de montage séparé
    // (création avortée, ou suppression qui n'a pas nettoyé le dossier) vit
    // sur le même périphérique que VOL_ROOT (le disque système) — "df" y
    // renvoie alors les stats du disque système, le faisant apparaître comme
    // un doublon fantôme de "Volume 1" (signalé par un utilisateur réel).
    // On l'ignore : ce n'est pas un vrai volume.
    if (fs.statSync(p).dev === volRootDev) continue;
    const {stdout:info} = await execLimited(`df -B1 --output=source,size,used ${sh(p)} 2>/dev/null | tail -n1`).catch(()=>({stdout:""}));
    const [device,sz,us] = info.trim().split(/\s+/);
    volumes.push({ name, label: labels[name] || name, path:p, device:device||"—", size:Number(sz)||0, used:Number(us)||0, system:false });
  }
  return volumes;
}
app.get("/api/storage/volumes", auth, async(req,res)=>{
  try { res.json(await getVolumesList()); } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/storage/volumes", auth, (req,res)=>{
  const { name, device } = req.body;
  const label = String(name||"").trim();
  if(!label || label.length>64 || /[\/\\]/.test(label)) return res.status(400).json({error:"Nom de volume invalide"});
  if(!device || !/^\/dev\/[a-zA-Z0-9]+$/.test(device)) return res.status(400).json({error:"Périphérique invalide"});
  // Le nom affiché (label) peut contenir espaces/accents/ponctuation, mais le
  // dossier/point de montage réel doit rester un identifiant "sûr" pour le
  // shell et fstab — slugifié à partir du label, avec suffixe numérique en
  // cas de collision avec un volume existant.
  fs.mkdirSync(VOL_ROOT,{recursive:true});
  const baseSlug = slugifyVolumeName(label);
  let slug = baseSlug, n = 2;
  while (fs.existsSync(path.join(VOL_ROOT, slug))) slug = `${baseSlug}-${n++}`;
  const mnt = path.join(VOL_ROOT, slug);
  const cmd = `
    mkfs.ext4 -F -L ${sh(slug.slice(0,16))} ${sh(device)}
    UUID=$(blkid -s UUID -o value ${sh(device)})
    mkdir -p ${sh(mnt)}
    grep -q "$UUID" /etc/fstab || echo "UUID=$UUID  ${mnt}  ext4  defaults,nofail  0  2" >> /etc/fstab
    systemctl daemon-reload
    ${hostNs()}mount ${sh(mnt)}
    chown gravity:gravity ${sh(mnt)}
    echo "Volume '${slug}' prêt sur ${mnt}"
  `;
  const jobId = runJob(cmd);
  saveVolumeLabel(slug, label);
  res.json({ok:true, jobId, name:slug});
});
// Renomme uniquement le nom affiché (le dossier/point de montage technique
// ne change pas — le renommer impliquerait de démonter/déplacer/re-fstab
// un volume potentiellement en cours d'utilisation, risqué pour peu de gain).
app.put("/api/storage/volumes/:name/label", auth, (req,res)=>{
  const name = req.params.name.replace(/[^a-zA-Z0-9_-]/g,"");
  const label = String(req.body?.label||"").trim();
  if (!name || name === SYSTEM_VOLUME_DIR) return res.status(400).json({error:"Volume invalide"});
  if (!fs.existsSync(path.join(VOL_ROOT, name))) return res.status(404).json({error:"Volume introuvable"});
  if (!label || label.length>64 || /[\/\\]/.test(label)) return res.status(400).json({error:"Nom de volume invalide"});
  saveVolumeLabel(name, label);
  res.json({ok:true});
});
// Un volume déclaré dans /etc/fstab dont le disque est présent peut se retrouver démonté (constaté après
// une mise à jour, sans redémarrage ; le disque USB reste là mais le dossier du volume est vide) : les
// données sont intactes, seul le montage manque. Ce contrôle remonte les volumes « UUID=… /srv/… » dont le
// disque est présent, au démarrage de la WebUI puis chaque minute (un disque USB rebranché est aussi remonté).
// Jamais pendant la suppression d'un volume (qui démonte exprès puis retire la ligne du fstab).
// Le service GravityOS tournait avec PrivateTmp=yes, donc dans un espace de montage PROPRE : un disque monté
// depuis le service (création d'un volume, remontage automatique, terminal de l'interface) n'existait que
// là — invisible de Samba, Docker, AMP… — et DISPARAISSAIT à chaque arrêt du service (donc à chaque mise à
// jour : « EXT4-fs: unmounting filesystem » dans la seconde qui suit « Stopping gravity-webui.service »).
// Les montages/démontages passent donc par l'espace de montage du système (PID 1) tant que le service a le
// sien ; `fixServiceUnitNamespace` retire PrivateTmp de l'unité (le service redémarre alors une fois).
function hostNs() {
  try { return fs.readlinkSync("/proc/self/ns/mnt") !== fs.readlinkSync("/proc/1/ns/mnt") ? "nsenter -t 1 -m " : ""; }
  catch { return ""; }
}
function fixServiceUnitNamespace(unitFile = "/etc/systemd/system/gravity-webui.service") {
  try {
    if (!fs.existsSync(unitFile)) return false;
    const cur = fs.readFileSync(unitFile, "utf8");
    if (!/^PrivateTmp=yes\s*$/m.test(cur)) return false;
    fs.writeFileSync(unitFile, cur.replace(/^PrivateTmp=yes[ \t]*\r?\n?/m, ""));
    console.log("Service GravityOS : PrivateTmp retiré (espace de montage du système) — redémarrage différé");
    execAsync("systemctl daemon-reload")
      .then(() => execAsync("systemd-run --on-active=5 --unit=gravity-webui-ns-fix-" + Date.now() + " /usr/bin/systemctl restart gravity-webui"))
      .catch(() => {});
    return true;
  } catch (e) { console.error("Espace de montage du service :", e.message); return false; }
}
// Les connexions Samba ouvertes pendant que le volume n'était pas monté restent dans le dossier VIDE du
// point de montage masqué : même après le remontage elles ne voient pas le disque (dossiers partagés
// « vides » côté Windows/Mac). On ferme donc les connexions aux partages situés sur ce volume : les
// clients se reconnectent tout seuls et voient alors le disque.
async function closeSmbSharesUnder(mnt) {
  const closed = [];
  try {
    let name = null;
    for (const l of fs.readFileSync("/etc/samba/smb.conf", "utf8").split("\n")) {
      const m = /^\[([^\]]+)\]\s*$/.exec(l.trimEnd());
      if (m) { name = m[1].trim(); continue; }
      const p = /^\s*path\s*=\s*(.+)$/i.exec(l);
      if (name && p) { const v = p[1].trim(); if (v === mnt || v.startsWith(mnt + "/")) closed.push(name); }
    }
    for (const n of closed) await execAsync("smbcontrol all close-share " + sh(n)).catch(() => {});
  } catch {}
  return closed;
}
let volumeOpUntil = 0;
async function remountMissingVolumes() {
  try {
    if (Date.now() < volumeOpUntil) return [];
    const remounted = [];
    for (const raw of fs.readFileSync("/etc/fstab", "utf8").split("\n")) {
      const line = raw.trim();
      if (!line || line.startsWith("#")) continue;
      const [dev, mnt] = line.split(/\s+/);
      const m = /^UUID=([0-9A-Fa-f-]+)$/.exec(dev || "");
      if (!m || !mnt || !mnt.startsWith("/srv/")) continue;
      if (!fs.existsSync(`/dev/disk/by-uuid/${m[1]}`)) continue; // disque absent : rien à remonter
      if (await execAsync(`findmnt -rn ${sh(mnt)}`).then(() => true, () => false)) continue; // déjà monté
      if (Date.now() < volumeOpUntil) return remounted;
      try { fs.mkdirSync(mnt, { recursive: true }); } catch {}
      try {
        await execAsync(`${hostNs()}mount ${sh(mnt)}`);
        remounted.push(mnt);
        await closeSmbSharesUnder(mnt);
        const name = path.basename(mnt);
        console.log(`Volume ${mnt} remonté automatiquement (disque présent mais non monté)`);
        pushNotification({
          key: `volume-remounted:${name}`, type: "warning",
          title: `Volume « ${name} » remonté automatiquement`,
          message: `Le disque était présent mais n'était plus monté (le ${new Date().toLocaleString("fr-FR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" })}). Vos données sont intactes.`,
          action: { appId: "settings", params: { section: "storage" }, label: "Voir le stockage" },
        });
      } catch (e) { console.error(`Remontage de ${mnt} impossible :`, String(e.stderr || e.message).trim().split("\n")[0]); }
    }
    return remounted;
  } catch (e) { console.error("Contrôle des volumes :", e.message); return []; }
}
app.delete("/api/storage/volumes/:name", auth, async(req,res)=>{
  const name = req.params.name.replace(/[^a-zA-Z0-9_-]/g,"");
  const mnt = path.join(VOL_ROOT, name);
  try {
    if(!fs.existsSync(mnt)) return res.status(404).json({error:"Volume introuvable"});
    volumeOpUntil = Date.now() + 20000;
    await execAsync(`${hostNs()}umount ${sh(mnt)} 2>/dev/null`).catch(()=>{});
    const fstab = fs.readFileSync("/etc/fstab","utf8").split("\n").filter(l=>!l.includes(mnt)).join("\n");
    fs.writeFileSync("/etc/fstab", fstab);
    await execAsync("systemctl daemon-reload").catch(()=>{});
    deleteVolumeLabel(name);
    // Le dossier qui servait de point de montage doit disparaître, sinon il
    // reste listé indéfiniment comme un volume fantôme aux stats du disque
    // système (même bug que celui qui affichait un ancien volume dupliqué).
    // rmdir échoue silencieusement si non vide (contenu du disque démonté
    // resté visible) ou déjà supprimé — jamais de perte de données.
    try { fs.rmdirSync(mnt); } catch {}
    res.json({ok:true, message:"Volume détaché — les données restent sur le disque (non effacées)"});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ── RAID logiciel (mdadm) ────────────────────────────────────────────────────
// mdadm --create /dev/md/<nom> assigne en interne un numéro de périphérique
// libre (souvent /dev/md127) et crée /dev/md/<nom> comme lien symbolique vers
// celui-ci — /proc/mdstat n'affiche que le nom numérique réel, donc pour
// retrouver le nom choisi par l'utilisateur il faut lire ces liens.
async function raidNameMap(){
  const {stdout} = await execAsync("ls -la /dev/md/ 2>/dev/null").catch(()=>({stdout:""}));
  const map = {};
  for (const line of stdout.split("\n")) {
    const m = line.match(/(\S+)\s*->\s*\.\.\/(md\d+)\s*$/);
    if (m) map[m[2]] = m[1];
  }
  return map;
}
app.get("/api/storage/raid", auth, async(req,res)=>{
  try {
    const [{stdout}, nameMap, flat, volumes] = await Promise.all([
      execAsync("cat /proc/mdstat").catch(()=>({stdout:""})),
      raidNameMap(),
      lsblkTree().then(lsblkFlat),
      getVolumesList().catch(()=>[]),
    ]);
    const lines = stdout.split("\n");
    const arrays = [];
    for (let i=0;i<lines.length;i++){
      const m = lines[i].match(/^(md\d+)\s*:\s*(active|inactive)\s*(\S+)?\s*(.*)$/);
      if (!m) continue;
      const [,dev,state,level,membersRaw] = m;
      const members = (membersRaw.match(/\S+\[\d+\]/g)||[]).map(x=>"/dev/"+x.replace(/\[\d+\].*/,""));
      // La ligne suivante contient l'état de santé "[UU]"/"[U_]" (un "_" =
      // disque manquant/dégradé) et la progression de resynchronisation
      // éventuelle ("resync"/"recovery = XX.X%") — absente une fois l'array
      // stable.
      const detailLine = lines[i+1] || "";
      const healthMatch = detailLine.match(/\[([U_]+)\]/);
      const resyncMatch = detailLine.match(/(?:resync|recovery)\s*=\s*([\d.]+)%/);
      const devPath = "/dev/"+dev;
      const lsblkEntry = flat.find(n => (n.path||("/dev/"+n.name)) === devPath);
      const volume = volumes.find(v => typeof v.device==="string" && v.device.startsWith(devPath));
      arrays.push({
        device: devPath,
        name: nameMap[dev] || dev,
        state,
        level: level ? level.replace(/^raid/,"") : "?",
        members,
        degraded: healthMatch ? healthMatch[1].includes("_") : false,
        resyncPercent: resyncMatch ? Number(resyncMatch[1]) : null,
        size: lsblkEntry ? Number(lsblkEntry.size)||0 : 0,
        volumeName: volume ? volume.label : null,
      });
    }
    res.json(arrays);
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/storage/raid", auth, (req,res)=>{
  const { name, level, devices } = req.body;
  if(!name || !/^[a-zA-Z0-9_-]+$/.test(name)) return res.status(400).json({error:"Nom invalide (lettres/chiffres/-/_ uniquement)"});
  if(!["0","1","5","6","10"].includes(String(level))) return res.status(400).json({error:"Niveau RAID invalide"});
  if(!Array.isArray(devices) || devices.length<2 || devices.some(d=>!/^\/dev\/[a-zA-Z0-9/]+$/.test(d))) return res.status(400).json({error:"Au moins 2 disques valides requis"});
  const minDevs = {0:2,1:2,5:3,6:4,10:4}[level];
  if(devices.length<minDevs) return res.status(400).json({error:`RAID${level} nécessite au moins ${minDevs} disques`});
  const safeName = name.replace(/[^a-zA-Z0-9_-]/g,"");
  const cmd = `
    set -e
    mdadm --create /dev/md/${safeName} --run --level=${level} --raid-devices=${devices.length} ${devices.map(sh).join(" ")} 2>&1
    mkdir -p /etc/mdadm
    mdadm --detail --scan > /etc/mdadm/mdadm.conf 2>&1 || true
    update-initramfs -u 2>&1 || true
    echo "RAID${level} '${safeName}' créé — synchronisation en arrière-plan (voir l'onglet Raid)"
  `;
  const jobId = runJob(cmd);
  res.json({ok:true, jobId});
});
app.delete("/api/storage/raid/:dev", auth, async(req,res)=>{
  const dev = "/dev/"+req.params.dev.replace(/[^a-zA-Z0-9]/g,"");
  try {
    // Récupère les disques membres avant l'arrêt (impossible à interroger
    // une fois l'array stoppé) pour effacer leur signature RAID ensuite —
    // sinon ils resteraient marqués "linux_raid_member" indéfiniment et
    // n'apparaîtraient plus jamais comme disques libres.
    const {stdout} = await execAsync(`mdadm --detail ${sh(dev)} 2>&1`).catch(()=>({stdout:""}));
    const members = [...stdout.matchAll(/\/dev\/\S+/g)].map(m=>m[0]).filter(p=>p!==dev+":" && p!==dev);
    await execAsync(`mdadm --stop ${sh(dev)} 2>&1`);
    for (const m of members) await execAsync(`mdadm --zero-superblock ${sh(m)} 2>&1`).catch(()=>{});
    const conf = fs.existsSync("/etc/mdadm/mdadm.conf") ? fs.readFileSync("/etc/mdadm/mdadm.conf","utf8") : "";
    if (conf) fs.writeFileSync("/etc/mdadm/mdadm.conf", conf.split("\n").filter(l=>!l.includes(dev)).join("\n"));
    res.json({ok:true, message:"RAID arrêté — les disques membres sont de nouveau disponibles (données effacées)"});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ── Pool à parité façon Unraid (SnapRAID + mergerfs) ────────────────────────
// Contrairement au RAID classique ci-dessus (mdadm, striping en blocs),
// chaque disque de données garde ici son propre système de fichiers — lisible
// individuellement même si le pool est cassé — et un ou plusieurs disques de
// parité permettent de reconstruire un disque perdu. mergerfs fusionne les
// disques de données en un seul point de montage (qui devient un Volume
// GravityOS normal, réutilisant getVolumesList()) ; SnapRAID calcule la
// parité à la demande (pas en temps réel, contrairement au RAID) via une
// synchronisation manuelle ou planifiée.
const SNAPRAID_POOL_ROOT = "/srv/raid-pools";
function snapraidConfPath(name){ return `/etc/snapraid-${name}.conf`; }
function snapraidSyncMarker(name){ return `/etc/snapraid-${name}.lastsync`; }

async function listSnapraidPools(){
  if (!fs.existsSync("/etc")) return [];
  const confFiles = fs.readdirSync("/etc").filter(f=>/^snapraid-.+\.conf$/.test(f));
  const pools = [];
  for (const file of confFiles) {
    const name = file.replace(/^snapraid-/,"").replace(/\.conf$/,"");
    const conf = fs.readFileSync(path.join("/etc",file), "utf8");
    const dataDisks = [...conf.matchAll(/^data\s+\S+\s+(\S+)/gm)].map(m=>m[1]);
    const parityDisks = [...conf.matchAll(/^parity\s+(\S+)/gm), ...conf.matchAll(/^\d-parity\s+(\S+)/gm)]
      .map(m=>path.dirname(m[1]));
    const mnt = path.join(VOL_ROOT, name);
    const {stdout:info} = await execLimited(`df -B1 --output=size,used ${sh(mnt)} 2>/dev/null | tail -n1`).catch(()=>({stdout:""}));
    const [sz,us] = info.trim().split(/\s+/);
    let lastSync = null;
    try { lastSync = fs.statSync(snapraidSyncMarker(name)).mtime.toISOString(); } catch {}
    pools.push({ name, mountpoint: mnt, dataDisks, parityDisks, size:Number(sz)||0, used:Number(us)||0, lastSync });
  }
  return pools;
}
app.get("/api/storage/snapraid", auth, async(req,res)=>{
  try { res.json(await listSnapraidPools()); } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/storage/snapraid", auth, (req,res)=>{
  const { name, dataDisks, parityDisks } = req.body;
  if(!name || !/^[a-zA-Z0-9_-]+$/.test(name)) return res.status(400).json({error:"Nom invalide (lettres/chiffres/-/_ uniquement)"});
  if(!Array.isArray(dataDisks) || dataDisks.length<2 || dataDisks.some(d=>!/^\/dev\/[a-zA-Z0-9/]+$/.test(d))) return res.status(400).json({error:"Au moins 2 disques de données valides requis"});
  if(!Array.isArray(parityDisks) || parityDisks.length<1 || parityDisks.some(d=>!/^\/dev\/[a-zA-Z0-9/]+$/.test(d))) return res.status(400).json({error:"Au moins 1 disque de parité valide requis"});
  const safeName = name.replace(/[^a-zA-Z0-9_-]/g,"");
  const poolDir = path.join(SNAPRAID_POOL_ROOT, safeName);
  const mnt = path.join(VOL_ROOT, safeName);
  const dataMnts = dataDisks.map((d,i)=>path.join(poolDir, `disk${i+1}`));
  const parityMnts = parityDisks.map((d,i)=>path.join(poolDir, `parity${i+1}`));

  const mkfsAndMount = (dev, target) => `
    mkfs.ext4 -F ${sh(dev)}
    mkdir -p ${sh(target)}
    UUID=$(blkid -s UUID -o value ${sh(dev)})
    grep -q "$UUID" /etc/fstab || echo "UUID=$UUID  ${target}  ext4  defaults,nofail  0  2" >> /etc/fstab
    ${hostNs()}mount ${sh(target)}
  `;

  const confLines = [
    // 1er disque de parité = directive "parity", les suivants (parité
    // double/triple) = "2-parity"/"3-parity" — SnapRAID n'accepte pas
    // plusieurs lignes "parity" pour ça, contrairement à "content"/"data".
    // Fichiers de contenu/parité préfixés d'un point (".snapraid.*") pour
    // qu'ils restent de simples fichiers cachés Unix plutôt que de polluer
    // la racine du pool fusionné vue par l'utilisateur (mergerfs expose le
    // contenu de chaque disque de données tel quel).
    ...parityMnts.map((p,i) => `${i===0 ? "parity" : `${i+1}-parity`} ${p}/.snapraid.parity`),
    ...dataMnts.map(d => `content ${d}/.snapraid.content`),
    ...dataMnts.map((d,i) => `data d${i+1} ${d}`),
    "exclude *.tmp",
    "exclude /lost+found/",
  ].join("\n");

  const mergerfsBranches = dataMnts.map(d=>d).join(":");
  // mergerfs refuse par défaut d'écrire sur une branche avec moins de 4 Gio
  // libres (option minfreespace) — sain sur un vrai NAS mais rend le pool
  // inutilisable dès qu'un disque approche du plein sans prévenir ("Aucun
  // espace disponible" alors qu'il en reste). Abaissé à 1 Gio, une marge
  // de sécurité réelle plutôt que ce seuil pensé pour de très gros volumes.

  const cmd = `
    set -e
    ${dataDisks.map((d,i)=>mkfsAndMount(d, dataMnts[i])).join("\n")}
    ${parityDisks.map((d,i)=>mkfsAndMount(d, parityMnts[i])).join("\n")}
    cat > ${sh(snapraidConfPath(safeName))} << 'EOF'
${confLines}
EOF
    mkdir -p ${sh(mnt)}
    grep -q " ${mnt} " /etc/fstab || echo "${mergerfsBranches}  ${mnt}  fuse.mergerfs  defaults,allow_other,use_ino,cache.files=partial,dropcacheonclose=true,category.create=mfs,minfreespace=1G,nofail  0  0" >> /etc/fstab
    systemctl daemon-reload
    ${hostNs()}mount ${sh(mnt)}
    chown gravity:${SHARED_GROUP} ${sh(mnt)}
    chmod 2775 ${sh(mnt)}
    snapraid -c ${sh(snapraidConfPath(safeName))} sync 2>&1
    touch ${sh(snapraidSyncMarker(safeName))}
    echo "Pool à parité '${safeName}' créé et première synchronisation terminée"
  `;
  const jobId = runJob(cmd);
  res.json({ok:true, jobId});
});
app.post("/api/storage/snapraid/:name/sync", auth, (req,res)=>{
  const name = req.params.name.replace(/[^a-zA-Z0-9_-]/g,"");
  if (!fs.existsSync(snapraidConfPath(name))) return res.status(404).json({error:"Pool introuvable"});
  const cmd = `
    set -e
    snapraid -c ${sh(snapraidConfPath(name))} sync 2>&1
    touch ${sh(snapraidSyncMarker(name))}
    echo "Synchronisation de '${name}' terminée"
  `;
  const jobId = runJob(cmd);
  res.json({ok:true, jobId});
});
app.delete("/api/storage/snapraid/:name", auth, async(req,res)=>{
  const name = req.params.name.replace(/[^a-zA-Z0-9_-]/g,"");
  const mnt = path.join(VOL_ROOT, name);
  const poolDir = path.join(SNAPRAID_POOL_ROOT, name);
  try {
    volumeOpUntil = Date.now() + 20000;
    await execAsync(`${hostNs()}umount ${sh(mnt)} 2>/dev/null`).catch(()=>{});
    if (fs.existsSync(poolDir)) {
      for (const sub of fs.readdirSync(poolDir)) {
        await execAsync(`${hostNs()}umount ${sh(path.join(poolDir,sub))} 2>/dev/null`).catch(()=>{});
      }
    }
    const fstab = fs.readFileSync("/etc/fstab","utf8").split("\n").filter(l=>!l.includes(` ${mnt} `) && !l.includes(poolDir)).join("\n");
    fs.writeFileSync("/etc/fstab", fstab);
    await execAsync("systemctl daemon-reload").catch(()=>{});
    fs.rmSync(snapraidConfPath(name), {force:true});
    fs.rmSync(snapraidSyncMarker(name), {force:true});
    res.json({ok:true, message:"Pool arrêté — les données restent sur chaque disque (non effacées), consultables individuellement"});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  SMB — version corrigée (parse natif, nmbd, testparm)
// ══════════════════════════════════════════════════════════════════════════════
app.get("/api/smb/shares", auth, (req,res) => {
  try {
    const conf = fs.readFileSync("/etc/samba/smb.conf","utf8");
    const shares = conf.split(/^\[/m).slice(1)
      .filter(s=>!/^(global|homes|printers|print\$)/.test(s))
      .map(s => {
        const name = s.match(/^([^\]]+)\]/)?.[1]?.trim()||"";
        const g = k => s.match(new RegExp(`${k}\\s*=\\s*(.+)`))?.[1]?.trim()||"";
        return { name, path:g("path"), guest_ok:g("guest ok")||"no", read_only:g("read only")||"no", comment:g("comment") };
      }).filter(s=>s.name);
    res.json(shares);
  } catch { res.json([]); }
});
const SMB_CONF = "/etc/samba/smb.conf";
const SMB_RESERVED = ["global", "homes", "printers", "print$"];
function smbSectionNames(conf) { return [...conf.matchAll(/^\[([^\]\r\n]+)\]/gm)].map(m => m[1].trim()); }
// Retire UNE section (nom exact, sans tenir compte de la casse) — pas d'expression régulière
// construite depuis le nom : un nom contenant des caractères spéciaux n'efface plus autre chose.
function removeSmbSection(conf, name) {
  const out = [];
  let skip = false;
  for (const l of conf.split("\n")) {
    const m = /^\[([^\]]+)\]\s*$/.exec(l.trimEnd());
    if (m) skip = m[1].trim().toLowerCase() === name.toLowerCase();
    if (!skip) out.push(l);
  }
  return out.join("\n");
}
// Rapport de testparm : lignes de problème + « chargé ». Le code de sortie varie selon la version de Samba
// (une erreur ancienne comme « unix password sync sans passwd program » le rend non nul chez certains
// et pas chez d'autres) : on compare donc avec l'état d'AVANT, au lieu de se fier au code de sortie.
async function testparmReport(file) {
  let out = "";
  try { out = (await execAsync("testparm -s " + sh(file) + " 2>&1")).stdout; }
  catch (e) { out = String(e.stdout || "") + String(e.stderr || ""); }
  const problems = out.split("\n").map(l => l.trim()).filter(l => /^ERROR|^Error loading|not boolean|^Unknown|badly formed|invalid|failed/i.test(l));
  return { problems, loaded: /Loaded services file OK/.test(out) };
}
// Écrit la nouvelle configuration ; si testparm y trouve un problème QUI N'EXISTAIT PAS avant, restaure l'ancienne.
// Une configuration déjà imparfaite (erreurs d'origine tolérées par Samba) ne bloque plus les changements.
async function writeSmbConfChecked(next, prev) {
  const tmp = path.join("/tmp", "gravity-smb-prev-" + crypto.randomBytes(4).toString("hex") + ".conf");
  fs.writeFileSync(tmp, prev);
  const before = await testparmReport(tmp);
  fs.unlink(tmp, () => {});
  fs.writeFileSync(SMB_CONF, next);
  const after = await testparmReport(SMB_CONF);
  const fresh = after.problems.filter(l => !before.problems.includes(l));
  if (fresh.length || (before.loaded && !after.loaded)) {
    fs.writeFileSync(SMB_CONF, prev);
    throw new Error("Configuration Samba refusée : " + (fresh.slice(0, 3).join(" ") || "fichier non chargé"));
  }
}
// Point de montage fstab (sous /srv/) qui contient `real` mais n'est pas monté ; null sinon.
async function unmountedVolumeOf(real) {
  try {
    for (const raw of fs.readFileSync("/etc/fstab", "utf8").split("\n")) {
      const l = raw.trim();
      if (!l || l.startsWith("#")) continue;
      const mnt = l.split(/\s+/)[1];
      if (!mnt || !mnt.startsWith("/srv/")) continue;
      if (real !== mnt && !real.startsWith(mnt + "/")) continue;
      if (!(await execAsync("findmnt -rn " + sh(mnt)).then(() => true, () => false))) return mnt;
    }
  } catch {}
  return null;
}
// Droits du CONTENU d'un dossier partagé : sans eux, les sous-dossiers existants (droits d'origine, souvent
// 700/750 ou propriétaire différent) restent inaccessibles aux comptes SMB alors que la racine du partage
// s'ouvre. Les comptes autorisés dans « Gérer les accès » sont membres du groupe « gravity » : on donne à ce
// groupe les droits par ACL POSIX (aucun changement de propriétaire), y compris par défaut pour les futurs
// fichiers. Disques sans droits Unix (FAT/exFAT/NTFS) : rien à faire, les droits viennent des options de montage.
function smbPermsScript(dir, readonly) {
  const g = readonly ? "rX" : "rwX";
  const plain = readonly ? "g+rX" : "g+rwX";
  return `d=${sh(dir)}
groupadd -f gravity
fs=$(findmnt -no FSTYPE -T "$d" 2>/dev/null)
case "$fs" in vfat|exfat|ntfs|ntfs3|fuseblk|msdos) echo "Ce disque ($fs) ne gère pas les droits Unix : rien à ajuster."; exit 0;; esac
command -v setfacl >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get install -y acl >/dev/null 2>&1 || true
if command -v setfacl >/dev/null 2>&1; then
  echo "Droits du groupe gravity (ACL) sur $d …"
  setfacl -R -m g:gravity:${g} "$d"; rc1=$?
  setfacl -R -d -m g:gravity:${g} "$d"; rc2=$?
  if [ $rc1 -ne 0 ] || [ $rc2 -ne 0 ]; then echo "(certains éléments n'ont pas pu être modifiés)"; exit 1; fi
else
  echo "setfacl indisponible : repli sur les droits Unix classiques"
  chgrp -R gravity "$d" && chmod -R ${plain} "$d"
fi`;
}
function applySmbSharePermissions(name, dir, readonly) {
  return runJob(smbPermsScript(dir, readonly), (ok, log) => {
    const when = new Date().toLocaleString("fr-FR", { day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit" });
    const tail = String(log).trim().split("\n").filter(l => !/^===|^\$ /.test(l)).slice(-2).join(" ").slice(0, 200);
    pushNotification({
      key: `smb-perms:${name}`, type: ok ? "info" : "warning",
      title: ok ? `Droits du partage « ${name} » appliqués` : `Droits du partage « ${name} » : terminé avec des avertissements`,
      message: ok ? `Le ${when} : les comptes autorisés dans « Gérer les accès » peuvent ouvrir tous les sous-dossiers.` : `Le ${when} : ${tail}`,
      action: { appId: "settings", params: { section: "services" }, label: "Ouvrir les services" },
    });
  });
}
// Partager un dossier de n'importe quel volume (ou clé USB montée), comme le sélecteur de dossiers.
app.post("/api/smb/shares", auth, async (req,res) => {
  const { name, path: p, comment, public: pub, readonly } = req.body || {};
  const n = typeof name === "string" ? name.trim() : "";
  if (!/^[A-Za-z0-9][A-Za-z0-9._ -]{0,38}$/.test(n)) return res.status(400).json({error:"Nom invalide (lettres, chiffres, espace, point, tiret ou souligné ; 39 caractères maximum)"});
  if (SMB_RESERVED.includes(n.toLowerCase())) return res.status(400).json({error:"Ce nom est réservé par Samba"});
  if (typeof p !== "string" || !p.startsWith("/") || /[\r\n\0%]/.test(p)) return res.status(400).json({error:"Chemin invalide"});
  let real;
  try { real = fs.realpathSync(p); if (!fs.statSync(real).isDirectory()) throw new Error("x"); }
  catch { return res.status(400).json({error:"Dossier introuvable : choisissez un dossier existant"}); }
  // Même règle que le sélecteur de dossiers (volumes et clés USB montées), liens symboliques résolus ;
  // jamais la racine qui contient tous les volumes.
  if (real === VOL_ROOT || !pathUnderRoots(real, await browseRoots())) return res.status(400).json({error:"Le dossier doit se trouver dans un volume (ou l'un de ses sous-dossiers)"});
  // Un volume déclaré dans /etc/fstab mais démonté : on partagerait le dossier VIDE du point de montage, et
  // les droits seraient posés sur lui au lieu du disque (constaté après un démontage pendant une mise à jour).
  if (await unmountedVolumeOf(real)) return res.status(409).json({error:"Ce volume n'est pas monté pour le moment (son dossier est vide) : il sera remonté automatiquement, ou remontez-le, puis réessayez."});
  try {
    const prev = fs.readFileSync(SMB_CONF, "utf8");
    if (smbSectionNames(prev).some(x => x.toLowerCase() === n.toLowerCase())) return res.status(409).json({error:"Un partage porte déjà ce nom"});
    const cmt = String(comment || n).replace(/[\r\n]+/g, " ").slice(0, 100);
    // Comme les partages d'usine : accès aux comptes du groupe « gravity » (voir « Gérer les accès »),
    // sauf partage invité explicitement demandé.
    const block = "\n[" + n + "]\n   comment = " + cmt + "\n   path = " + real + "\n   browseable = yes\n   read only = " + (readonly ? "yes" : "no") + "\n   guest ok = " + (pub ? "yes" : "no") + "\n" + (pub ? "" : "   valid users = @gravity\n") + "   create mask = 0664\n   directory mask = 0775\n   force group = gravity\n";
    await writeSmbConfChecked(prev.replace(/\s*$/, "\n") + block, prev);
    // Le groupe « gravity » doit pouvoir écrire dans le dossier (le dossier lui-même, pas son contenu) ;
    // sans effet sur un disque qui ne gère pas les droits Unix (NTFS, exFAT).
    if (!readonly) {
      await execAsync("groupadd -f gravity").catch(() => {});
      await execAsync("chgrp gravity " + sh(real) + " && chmod g+rwxs " + sh(real)).catch(() => {});
    }
    await execAsync("systemctl reload smbd 2>/dev/null; systemctl reload nmbd 2>/dev/null").catch(() => {});
    // Le contenu existant du dossier peut être long à traiter : en arrière-plan, la fin est notifiée.
    const jobId = applySmbSharePermissions(n, real, !!readonly);
    res.json({ok:true, path: real, jobId});
  } catch(e) { res.status(500).json({error:e.message}); }
});
app.post("/api/smb/shares/:name/permissions", auth, async (req,res) => {
  const n = String(req.params.name || "").trim();
  try {
    const conf = fs.readFileSync(SMB_CONF, "utf8");
    if (SMB_RESERVED.includes(n.toLowerCase()) || !smbSectionNames(conf).some(x => x.toLowerCase() === n.toLowerCase())) return res.status(404).json({error:"Partage introuvable"});
    // lignes de la section demandée
    let inSec = false; const body = [];
    for (const l of conf.split("\n")) {
      const m = /^\[([^\]]+)\]\s*$/.exec(l.trimEnd());
      if (m) { inSec = m[1].trim().toLowerCase() === n.toLowerCase(); continue; }
      if (inSec) body.push(l);
    }
    const get = (k) => (body.map(l => new RegExp("^\\s*" + k + "\\s*=\\s*(.+)$", "i").exec(l)).find(Boolean) || [])[1]?.trim() || "";
    const p = get("path");
    let real; try { real = fs.realpathSync(p); if (!fs.statSync(real).isDirectory()) throw new Error("x"); } catch { return res.status(400).json({error:"Le dossier de ce partage est introuvable"}); }
    if (real === VOL_ROOT || !pathUnderRoots(real, await browseRoots())) return res.status(400).json({error:"Ce dossier n'est pas dans un volume : droits non modifiés"});
    if (await unmountedVolumeOf(real)) return res.status(409).json({error:"Ce volume n'est pas monté pour le moment : il sera remonté automatiquement, puis réessayez."});
    const jobId = applySmbSharePermissions(n, real, /^(yes|true|1)$/i.test(get("read only")));
    res.json({ok:true, jobId});
  } catch(e) { res.status(500).json({error:e.message}); }
});
app.delete("/api/smb/shares/:name", auth, async (req,res) => {
  const n = String(req.params.name || "").trim();
  if (SMB_RESERVED.includes(n.toLowerCase())) return res.status(400).json({error:"Ce partage système ne peut pas être retiré"});
  try {
    const prev = fs.readFileSync(SMB_CONF, "utf8");
    if (!smbSectionNames(prev).some(x => x.toLowerCase() === n.toLowerCase())) return res.status(404).json({error:"Partage introuvable"});
    await writeSmbConfChecked(removeSmbSection(prev, n), prev);
    await execAsync("systemctl reload smbd 2>/dev/null; systemctl reload nmbd 2>/dev/null").catch(() => {});
    res.json({ok:true});
  } catch(e) { res.status(500).json({error:e.message}); }
});
app.get("/api/smb/status", auth, async (req,res) => {
  try {
    const [smbd,nmbd] = await Promise.all([
      execAsync("systemctl is-active smbd").catch(()=>({stdout:"inactive"})),
      execAsync("systemctl is-active nmbd").catch(()=>({stdout:"inactive"}))
    ]);
    const ip = (await execAsync("hostname -I 2>/dev/null").catch(()=>({stdout:"?"}))).stdout.trim().split(" ")[0];
    res.json({ ...(await serviceAccessSummary("smb")), smbd:smbd.stdout.trim(), nmbd:nmbd.stdout.trim(), ip, path:`\\\\${ip}\\public` });
  } catch(e) { res.status(500).json({error:e.message}); }
});
app.post("/api/smb/toggle", auth, async (req,res) => {
  try {
    const { stdout } = await execAsync("systemctl is-active smbd").catch(()=>({stdout:"inactive"}));
    const cmd = stdout.trim()==="active" ? "stop" : "start";
    await execAsync(`systemctl ${cmd} smbd; systemctl ${cmd} nmbd`);
    res.json({ok:true, running: cmd==="start"});
  } catch(e) { res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  NFS / FTP / PROXY (inchangé)
// ══════════════════════════════════════════════════════════════════════════════
app.get("/api/nfs/exports", auth, (req,res) => { try{const r=fs.readFileSync("/etc/exports","utf8");res.json(r.split("\n").filter(l=>l.trim()&&!l.startsWith("#")).map(l=>{const[p,...o]=l.trim().split(/\s+/);return{path:p.split("\\040").join(" "),options:o.join(" ")};} ));}catch{res.json([]);} });
// Réseaux locaux de la machine (interfaces physiques seulement, pas les ponts
// Docker/libvirt) : défaut des exports NFS à la place de "*" (tout Internet
// si le port est redirigé). Exemple : ["192.168.1.0/24"].
function localSubnets() {
  const out = new Set();
  for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
    if (/^(lo|docker|br-|veth|virbr|vnet|macvtap|gravity-vmlink)/.test(name)) continue;
    for (const a of addrs || []) {
      if (a.family !== "IPv4" || a.internal || !a.netmask) continue;
      const ip = a.address.split(".").map(Number), mask = a.netmask.split(".").map(Number);
      const bits = mask.reduce((n, o) => n + o.toString(2).replace(/0/g, "").length, 0);
      out.add(`${ip.map((o, i) => o & mask[i]).join(".")}/${bits}`);
    }
  }
  return [...out];
}
app.post("/api/nfs/exports", auth, async (req,res) => {
  const { path: p, clients, options } = req.body || {};
  // Écrit tel quel dans /etc/exports : toute valeur non validée permettrait
  // d'injecter d'autres lignes d'export (retour à la ligne, espaces).
  if (typeof p !== "string" || !/^\/[A-Za-z0-9._\/+@ -]*$/.test(p) || p.includes("..")) return res.status(400).json({error:"Chemin invalide"});
  // Seulement un dossier existant d'un volume (ou l'un de ses sous-dossiers) :
  // pas de dossier système, et le lien symbolique est résolu avant la vérification.
  let real;
  try { real = fs.realpathSync(p); if (!fs.statSync(real).isDirectory()) throw new Error("x"); } catch { return res.status(400).json({error:"Dossier introuvable : choisissez un dossier existant d'un volume"}); }
  if (real === VOL_ROOT || !real.startsWith(VOL_ROOT + path.sep)) return res.status(400).json({error:"Le dossier doit se trouver dans un volume (ou l'un de ses sous-dossiers)"});
  const opts = (typeof options === "string" && options.trim()) ? options.trim() : "rw,sync,no_subtree_check";
  if (!/^[a-z_0-9=:,.-]+$/.test(opts)) return res.status(400).json({error:"Options NFS invalides"});
  let list = (typeof clients === "string" ? clients : "").split(/[\s,]+/).filter(Boolean);
  if (!list.length) list = localSubnets();
  if (!list.length) return res.status(400).json({error:"Aucun réseau local détecté : précisez les clients autorisés (ex : 192.168.1.0/24)"});
  // Accepté : "*", IPv4 ou IPv4/CIDR, IPv6[/CIDR], nom d'hôte (jokers * ? permis).
  const validClient = c => /^\*$/.test(c) || /^(\d{1,3}\.){3}\d{1,3}(\/\d{1,2})?$/.test(c) || /^[0-9a-fA-F:]*:[0-9a-fA-F:]*(\/\d{1,3})?$/.test(c) || /^[A-Za-z0-9*?][A-Za-z0-9.*?-]*$/.test(c);
  if (list.some(c => !validClient(c))) return res.status(400).json({error:"Client NFS invalide (adresse IP, réseau CIDR comme 192.168.1.0/24, ou nom d'hôte)"});
  try {
    fs.appendFileSync("/etc/exports", `\n${real.split(" ").join("\\040")}  ${list.map(c => `${c}(${opts})`).join(" ")}\n`);
    await execAsync("exportfs -ra");
    res.json({ok:true, clients:list});
  } catch(e) { res.status(500).json({error:e.message}); }
});
// Service NFS (nfs-server) : activé/désactivé comme les autres services de fichiers.
// enable/disable --now pour que le choix survive à un redémarrage du NAS.
app.get("/api/nfs/status", auth, async (req,res) => {
  const { stdout } = await execAsync("systemctl is-active nfs-server").catch(e => ({ stdout: e.stdout || "inactive" }));
  res.json({ active: String(stdout).trim() === "active" });
});
app.post("/api/nfs/toggle", auth, async (req,res) => {
  try {
    const { stdout } = await execAsync("systemctl is-active nfs-server").catch(e => ({ stdout: e.stdout || "inactive" }));
    const on = String(stdout).trim() !== "active";
    await execAsync(`systemctl ${on ? "enable" : "disable"} --now nfs-server`);
    res.json({ ok: true, running: on });
  } catch(e) { res.status(500).json({ error: e.message }); }
});
// Retire un export de /etc/exports (toutes les lignes dont le dossier est `path`).
// Les commentaires et les autres exports sont conservés tels quels.
app.delete("/api/nfs/exports", auth, async (req,res) => {
  const p = String(req.query.path || "");
  if (!p.startsWith("/") || /[\r\n\t]/.test(p)) return res.status(400).json({error:"Chemin invalide"});
  try {
    const lines = fs.readFileSync("/etc/exports", "utf8").split("\n");
    const kept = lines.filter(l => l.trim().split(/\s+/)[0].split("\\040").join(" ") !== p || l.trim().startsWith("#"));
    if (kept.length === lines.length) return res.status(404).json({error:"Export introuvable"});
    fs.writeFileSync("/etc/exports", kept.join("\n"));
    // exportfs -ra retire aussi du noyau les exports qui ne sont plus dans le fichier
    await execAsync("exportfs -ra").catch(() => {});
    res.json({ok:true});
  } catch(e) { res.status(500).json({error:e.message}); }
});
// Anciens exports d'usine de l'ISO (dossier public ouvert à tout le monde avec
// no_root_squash, media sur 192.168/16) : un NAS ne doit en avoir aucun par défaut.
// Seules les lignes EXACTEMENT identiques à celles d'usine sont retirées.
function removeFactoryNfsExports() {
  try {
    const FACTORY = [
      "/srv/shares/public  *(rw,sync,no_subtree_check,no_root_squash)",
      "/srv/shares/media   192.168.0.0/16(rw,sync,no_subtree_check)",
    ];
    const lines = fs.readFileSync("/etc/exports", "utf8").split("\n");
    const kept = lines.filter(l => !FACTORY.includes(l.trimEnd()));
    if (kept.length === lines.length) return false;
    fs.writeFileSync("/etc/exports", kept.join("\n"));
    execAsync("exportfs -ra").catch(() => {});
    console.log("NFS : exports d'usine retirés (aucun export par défaut)");
    return true;
  } catch { return false; }
}
app.get("/api/ftp/status", auth, async (req,res) => {
  const summary = await serviceAccessSummary("ftp").catch(() => ({ allowedUsers: 0, allowedAdmins: [] }));
  try { const {stdout}=await execAsync("systemctl is-active vsftpd"); res.json({active:stdout.trim()==="active", ...summary}); }
  catch { res.json({active:false, ...summary}); }
});
// Bug corrigé le 2026-08-23 : "systemctl is-active" renvoie un code de
// sortie non-nul (donc une promesse rejetée) quand le service est déjà
// arrêté — sans le .catch() ci-dessous, activer vsftpd depuis l'arrêt
// échouait toujours (l'utilisateur ne pouvait jamais l'allumer), même
// pattern déjà correctement géré pour /api/smb/toggle juste au-dessus.
app.post("/api/ftp/toggle", auth, async (req,res) => {
  try {
    const { stdout } = await execAsync("systemctl is-active vsftpd").catch(()=>({stdout:"inactive"}));
    const cmd = stdout.trim()==="active" ? "stop" : "start";
    await execAsync(`systemctl ${cmd} vsftpd`);
    res.json({ok:true, running: cmd==="start"});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ── Accès par service (WebDAV, SMB, FTP) ────────────────────────────────────
// Chaque service de partage a une LISTE d'utilisateurs autorisés, choisie dans
// Paramètres > Services (bouton "Gérer les accès"). Un compte administrateur
// n'a donc accès à un service que s'il est coché explicitement — la fuite d'un
// mot de passe de service (ex. FTP en clair) ne donne plus l'administration du
// NAS. Les utilisateurs se connectent avec le MOT DE PASSE DE LEUR COMPTE NAS.
// Fichier : /etc/gravity/service-access.json  { "webdav": ["alice", ...] }
const SERVICE_ACCESS_FILE = `${CFG}/service-access.json`;
const ACCESS_SERVICES = { webdav: "WebDAV", smb: "SMB (Samba)", ftp: "FTP" };
function loadServiceAccess() { try { const o = JSON.parse(fs.readFileSync(SERVICE_ACCESS_FILE,"utf8")); return o && typeof o === "object" ? o : {}; } catch { return {}; } }
function saveServiceAccess(o) { fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(SERVICE_ACCESS_FILE, JSON.stringify(o,null,2), { mode: 0o644 }); }

// Comptes du NAS (uid ≥ 1000) avec leur rôle : "administrateur" = rôle admin ou
// groupe sudo (accès total à la machine) ; "désactivé" = mot de passe verrouillé.
async function listNasUsers() {
  // uid 1000-59999 : comptes ordinaires (60000+ réservé aux comptes de service,
  // ex. libvirt-qemu 64055)
  const { stdout } = await execAsync("getent passwd | awk -F: '$3>=1000 && $3<60000{print $1\",\"$5}'").catch(() => ({ stdout: "" }));
  const roles = loadRoles();
  return Promise.all(stdout.trim().split("\n").filter(Boolean).map(async (l) => {
    const [username, fullname] = l.split(",");
    const [roleId, groups, status] = await Promise.all([
      userRoleId(username),
      execAsync(`id -nG ${sh(username)}`).then(r => r.stdout).catch(() => ""),
      userStatus(username),
    ]);
    const role = roles.find(r => r.id === roleId);
    return {
      username,
      fullname: fullname || "",
      role: role ? role.name : "Utilisateur",
      isAdmin: !!(role && role.isAdmin) || /(^|\s)sudo(\s|$)/.test(groups),
      disabled: status === "Désactivé",
    };
  }));
}

// ── Application des listes d'accès : SMB, FTP ────────────────────────────────
// Résumé affiché dans les onglets : nombre d'autorisés et administrateurs
// autorisés (à revoir : un administrateur ne devrait pas avoir accès aux services).
async function serviceAccessSummary(svc) {
  const allowed = new Set(Array.isArray(loadServiceAccess()[svc]) ? loadServiceAccess()[svc] : []);
  const users = await listNasUsers().catch(() => []);
  return { allowedUsers: allowed.size, allowedAdmins: users.filter(u => u.isAdmin && allowed.has(u.username)).map(u => u.username) };
}

// ── SMB (Samba) : l'accès = compte Samba ACTIVÉ ──────────────────────────────
// Les partages (smb.conf) ne changent pas : on active (smbpasswd -e) les comptes
// Samba des utilisateurs cochés et on désactive (-d) les autres, qui reçoivent
// alors "compte désactivé" (pas de repli invité : le compte existe). Un compte
// Linux désactivé (passwd -l) est aussi désactivé côté Samba, qui ne lit pas le
// verrouillage Linux. Un compte Samba n'existe que si un mot de passe a été défini
// (smbpasswd -a) : on ne peut pas le créer ici sans connaître ce mot de passe.
async function sambaAccounts() {
  const out = (await execAsync("pdbedit -L -v").catch(() => ({ stdout: "" }))).stdout;
  const res = {};
  for (const blk of out.split(/^-{5,}\s*$/m)) {
    const name = /^Unix username:\s*(\S+)/m.exec(blk)?.[1];
    const flags = /^Account Flags:\s*\[([^\]]*)\]/m.exec(blk)?.[1];
    if (name) res[name] = { disabled: /D/.test(flags || "") };
  }
  return res;
}
// Coupe les connexions SMB ouvertes d'un utilisateur. Le processus smbd d'une
// connexion tourne en root (pas sous le compte de l'utilisateur) : `pkill -u` ne
// le voit pas ; on retrouve le PID de sa session par `smbstatus -b`.
async function killSmbSessions(user) {
  const out = (await execAsync("smbstatus -b").catch(() => ({ stdout: "" }))).stdout;
  for (const line of out.split("\n")) {
    const m = /^\s*(\d+)\s+(\S+)\s/.exec(line);
    if (m && m[2] === user) await execAsync(`kill ${m[1]}`).catch(() => {});
  }
}
async function applySmbAccess(removed = []) {
  try {
    const allowed = new Set(loadServiceAccess().smb || []);
    const nas = await listNasUsers();
    const byName = new Map(nas.map(u => [u.username, u]));
    const accounts = await sambaAccounts();
    for (const [name, st] of Object.entries(accounts)) {
      const u = byName.get(name);
      if (!u) continue; // comptes hors NAS (nobody, services) : non gérés ici
      const want = allowed.has(name) && !u.disabled;
      if (want && st.disabled) await execAsync(`smbpasswd -e ${sh(name)}`).catch(() => {});
      if (!want && !st.disabled) await execAsync(`smbpasswd -d ${sh(name)}`).catch(() => {});
    }
    // Un compte désactivé reste connecté tant que sa session dure : on la coupe.
    for (const name of removed) await killSmbSessions(name);
    return true;
  } catch (e) { console.error("Accès SMB:", e.message); return false; }
}
// Partages ouverts aux invités (accès anonyme) : hors de la liste d'accès.
function smbGuestShares() {
  try {
    return fs.readFileSync("/etc/samba/smb.conf", "utf8").split(/^\[/m).slice(1)
      .map(s => ({ name: /^([^\]]+)\]/.exec(s)?.[1]?.trim() || "", guest: /^\s*guest ok\s*=\s*yes\s*$/mi.test(s) }))
      .filter(s => s.guest && s.name && !/^(global|homes|printers|print\$)$/i.test(s.name))
      .map(s => s.name);
  } catch { return []; }
}

// ── FTP (vsftpd) : l'accès = /etc/vsftpd.userlist ────────────────────────────
// vsftpd.conf embarque userlist_enable=YES + userlist_deny=NO : seuls les
// utilisateurs listés peuvent se connecter (vérifié avant le mot de passe), avec
// le mot de passe de leur compte (PAM). Liste vide = personne.
const FTP_USERLIST = "/etc/vsftpd.userlist";
async function ftpActive() { return execAsync("systemctl is-active vsftpd").then(() => true).catch(() => false); }
// vsftpd exige que le répertoire personnel existe réellement (même avec
// local_root), sinon "500 OOPS: cannot change directory" à la connexion.
async function ensureHomeDir(user) {
  const home = (await execAsync(`getent passwd ${sh(user)} | cut -d: -f6`).catch(() => ({ stdout: "" }))).stdout.trim();
  if (!home || fs.existsSync(home)) return;
  await execAsync(`mkdir -p ${sh(home)} && chown ${sh(user)}: ${sh(home)} && chmod 750 ${sh(home)}`).catch(() => {});
}
async function applyFtpAccess(removed = []) {
  try {
    const list = (loadServiceAccess().ftp || []).filter(u => /^[a-z_][a-z0-9_-]*$/.test(u));
    await execAsync("grep -qxF '/usr/sbin/nologin' /etc/shells || echo '/usr/sbin/nologin' >> /etc/shells").catch(() => {});
    for (const u of list) await ensureHomeDir(u);
    fs.writeFileSync(FTP_USERLIST, list.map(u => u + "\n").join(""));
    // La liste n'est lue qu'à la connexion : redémarrer coupe les sessions des comptes retirés.
    if (removed.length && await ftpActive()) await execAsync("systemctl restart vsftpd").catch(() => {});
    return true;
  } catch (e) { console.error("Accès FTP:", e.message); return false; }
}

// Les partages Samba (valid users = @gravity, force group = gravity) et le dossier
// /srv/shares (chroot FTP) sont écrits avec le groupe "gravity" : un utilisateur
// autorisé en SMB ou en FTP doit en être membre pour y accéder, et le perd quand
// il n'est plus autorisé nulle part. Les comptes qui ont "gravity" pour groupe
// principal (le compte d'usine) ne sont pas concernés.
async function syncSharesGroup() {
  try {
    const acc = loadServiceAccess();
    const want = new Set([...(acc.smb || []), ...(acc.ftp || [])]);
    const members = new Set(((await execAsync("getent group gravity").catch(() => ({ stdout: "" }))).stdout.trim().split(":")[3] || "").split(",").filter(Boolean));
    await execAsync("groupadd -f gravity").catch(() => {});
    for (const u of (await listNasUsers()).map(x => x.username)) {
      if (u === "gravity") continue;
      if (want.has(u) && !members.has(u)) await execAsync(`usermod -aG gravity ${sh(u)}`).catch(() => {});
      if (!want.has(u) && members.has(u)) await execAsync(`gpasswd -d ${sh(u)} gravity`).catch(() => {});
    }
  } catch (e) { console.error("Groupe des partages:", e.message); }
}

async function applyServiceAccess(svc, removed = []) {
  if (svc === "webdav") await refreshWebdavAuth();
  else if (svc === "smb") await applySmbAccess(removed);
  else if (svc === "ftp") await applyFtpAccess(removed);
  if (svc === "smb" || svc === "ftp") await syncSharesGroup();
}

// Remarques affichées en haut de la boîte de dialogue d'un service.
function serviceNotes(svc) {
  if (svc === "smb") {
    const guest = smbGuestShares();
    return [
      ...(guest.length ? [`Le${guest.length > 1 ? "s" : ""} partage${guest.length > 1 ? "s" : ""} « ${guest.join(", ")} » ${guest.length > 1 ? "sont ouverts" : "est ouvert"} à tout le monde sans compte (accès invité) : cette liste ne ${guest.length > 1 ? "les" : "le"} concerne pas.`] : []),
      "Un utilisateur doit avoir un compte Samba pour se connecter : il est créé quand son mot de passe est défini dans l'application « Utilisateurs ».",
    ];
  }
  if (svc === "ftp") return ["Le FTP classique n'est pas chiffré : le mot de passe du compte circule en clair sur le réseau local. N'autorisez que des comptes « Utilisateur » dont le mot de passe n'est pas celui d'un administrateur."];
  return [];
}

// Au démarrage, pour les NAS déjà installés : SMB et FTP sont en service, donc
// la liste de départ reproduit l'accès réel d'avant (comptes Samba actifs, comptes
// de /etc/vsftpd.userlist) pour ne rien couper ; les administrateurs qui y figurent
// sont signalés dans l'onglet (« à revoir »). Sur une installation neuve (assistant
// pas encore terminé) les listes restent vides : voir initServiceAccessAfterWizard.
// Les noms de comptes disparus sont retirés de toutes les listes.
async function migrateServiceAccessLists() {
  try {
    if (!fs.existsSync(WIZARD)) return false;
    const access = loadServiceAccess();
    const nas = new Set((await listNasUsers()).map(u => u.username));
    let changed = false;
    if (!Array.isArray(access.smb)) {
      const acc = await sambaAccounts();
      access.smb = Object.entries(acc).filter(([u, s]) => nas.has(u) && !s.disabled).map(([u]) => u).sort();
      changed = true;
      console.log(`SMB : liste d'accès initialisée avec les ${access.smb.length} compte(s) Samba actif(s) existant(s) — à revoir dans Paramètres > Services`);
    }
    if (!Array.isArray(access.ftp)) {
      let cur = [];
      try { cur = fs.readFileSync(FTP_USERLIST, "utf8").split("\n").map(l => l.trim()).filter(Boolean); } catch {}
      access.ftp = [...new Set(cur.filter(u => nas.has(u)))].sort();
      changed = true;
    }
    for (const svc of Object.keys(access)) {
      if (!Array.isArray(access[svc])) continue;
      const kept = access[svc].filter(u => nas.has(u));
      if (kept.length !== access[svc].length) { access[svc] = kept; changed = true; }
    }
    if (changed) saveServiceAccess(access);
    return changed;
  } catch (e) { console.error("Listes d'accès:", e.message); return false; }
}
// Fin de l'assistant (installation neuve) : SMB et FTP démarrent SANS aucun
// utilisateur autorisé — le compte administrateur qui vient d'être créé n'a donc
// accès à aucun service tant qu'il n'est pas coché.
async function initServiceAccessAfterWizard() {
  try {
    const acc = loadServiceAccess();
    let ch = false;
    for (const s of ["smb", "ftp"]) if (!Array.isArray(acc[s])) { acc[s] = []; ch = true; }
    if (ch) saveServiceAccess(acc);
    await applySmbAccess(); await applyFtpAccess(); await syncSharesGroup();
  } catch (e) { console.error("Listes d'accès (assistant):", e.message); }
}

// ── Pare-feu : services de partage joignables depuis le réseau local seulement ──
// HTTP/FTP/SMB + mot de passe de compte ne doivent pas être joignables depuis
// Internet si la box redirige le port. Idempotent : une règle « Anywhere » est
// remplacée par une règle par plage privée.
const PRIVATE_RANGES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"];
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
// Règles ajoutées à ufw, avec la syntaxe exacte des commandes (« ufw allow 445/tcp »,
// « ufw allow from 10.0.0.0/8 to any port 445 proto tcp ») : lisibles pare-feu actif
// ou non, et sert de base à l'idempotence (une règle est présente si sa ligne l'est).
async function ufwAddedRules() {
  return (await execAsync("ufw show added").catch(() => ({ stdout: "" }))).stdout.split("\n").map(l => l.trim()).filter(l => l.startsWith("ufw "));
}
// Plages IPv6 locales (fc00::/7, fe80::/10) seulement si ufw gère l'IPv6 : sinon
// chaque commande échouerait à chaque démarrage. Les postes du réseau local
// joignent souvent le NAS en IPv6 lien-local (résolution par nom).
function lanRanges() {
  let v6 = true;
  try { v6 = !/^\s*IPV6\s*=\s*no\b/mi.test(fs.readFileSync("/etc/default/ufw", "utf8")); } catch {}
  return PRIVATE_RANGES.filter(r => v6 || !r.includes(":"));
}
// Idempotent : une règle « ouvert à tous » est supprimée, puis une règle par plage
// locale est ajoutée si elle manque. `always` : même pare-feu inactif (règles
// écrites pour son activation future).
async function restrictPortsToLan(specs, label, { always = false } = {}) {
  try {
    const st = (await execAsync("ufw status").catch(() => ({ stdout: "" }))).stdout;
    if (!always && !/Status: active/i.test(st)) return false;
    const added = await ufwAddedRules();
    const ranges = lanRanges();
    let changed = false;
    for (const { port, proto } of specs) {
      for (const generic of [`ufw allow ${port}/${proto}`, `ufw allow ${port}`]) {
        if (added.includes(generic)) { await execAsync(generic.replace("ufw allow", "ufw delete allow")).catch(() => {}); changed = true; }
      }
      for (const r of ranges) {
        const rule = `ufw allow from ${r} to any port ${port} proto ${proto}`;
        if (!added.includes(rule)) { await execAsync(rule).catch(() => {}); changed = true; }
      }
    }
    if (changed) console.log(`Pare-feu : ${label} limité au réseau local`);
    return changed;
  } catch (e) { console.error(`Pare-feu ${label}:`, e.message); return false; }
}
// Supprime toutes les règles ufw d'un port (ancien port SSH après un changement).
async function removeUfwPortRules(port, proto) {
  const p = escapeRe(String(port));
  const re = new RegExp(`^ufw allow (from \\S+ to any port ${p}( proto ${proto})?|${p}(/${proto})?)$`);
  for (const rule of await ufwAddedRules()) if (re.test(rule)) await execAsync(rule.replace(/^ufw allow/, "ufw delete allow")).catch(() => {});
}
// Port(s) SSH réellement configurés (Paramètres > Terminal permet de le changer).
function sshPorts() {
  try {
    const found = [...fs.readFileSync("/etc/ssh/sshd_config", "utf8").matchAll(/^\s*Port\s+(\d+)/gm)].map(m => m[1]);
    return found.length ? [...new Set(found)] : ["22"];
  } catch { return ["22"]; }
}
// NFS, DLNA et SSH ne sont pas joignables depuis Internet : réseau local seulement.
// (SSH : les sessions déjà ouvertes continuent ; seules les nouvelles connexions
// venant d'une adresse non locale sont refusées. Pour s'administrer à distance,
// passer par un VPN dont les adresses sont locales, ex. Tailscale 100.64.0.0/10.)
async function restrictOtherServicesFirewall() {
  await restrictPortsToLan([{ port: "2049", proto: "tcp" }], "NFS");
  await restrictPortsToLan([{ port: "8200", proto: "tcp" }, { port: "1900", proto: "udp" }], "DLNA");
  await restrictPortsToLan(sshPorts().map(p => ({ port: p, proto: "tcp" })), "SSH");
}
// Au démarrage : listes d'accès, application SMB/FTP, ports limités au réseau local.
async function ensureSharingServices() {
  await migrateServiceAccessLists();
  if (fs.existsSync(WIZARD)) { await applySmbAccess(); await applyFtpAccess(); await syncSharesGroup(); }
  await restrictPortsToLan([{ port: "445", proto: "tcp" }, { port: "139", proto: "tcp" }, { port: "137", proto: "udp" }, { port: "138", proto: "udp" }, { port: "3702", proto: "udp" }, { port: "5357", proto: "tcp" }], "SMB");
  await restrictPortsToLan([{ port: "21", proto: "tcp" }, { port: "49152:49200", proto: "tcp" }], "FTP");
}

// ── WebDAV (rclone serve webdav) — désactivé par défaut après installation ──
// rclone ne connaît aucun compte : il délègue chaque connexion à
// webdav-auth.js (--auth-proxy), qui vérifie la liste d'accès + le mot de passe
// du compte NAS. Le service ne démarre pas sans ce programme (ConditionPathExists).
// Limite de rclone : un compte déjà connecté est gardé en cache ~5 min (les
// mauvais mots de passe sont alors refusés sans rappeler le programme, donc sans
// délai) ; chaque changement de liste, de mot de passe ou de statut redémarre
// donc le service (refreshWebdavAuth), et le port n'est ouvert qu'au réseau local.
const WEBDAV_UNIT = "/etc/systemd/system/gravity-webdav.service";
const WEBDAV_OLD_ENV = "/etc/gravity/webdav.env"; // ancien compte unique (retiré)
const WEBDAV_AUTH = path.join(__dirname, "webdav-auth.js");
function webdavUnitText() {
  return `[Unit]
Description=GravityOS WebDAV (rclone)
After=network.target
ConditionPathExists=${WEBDAV_AUTH}

[Service]
ExecStart=/usr/bin/rclone serve webdav --addr :8081 --auth-proxy ${WEBDAV_AUTH} --vfs-cache-mode writes
Restart=on-failure

[Install]
WantedBy=multi-user.target
`;
}
async function webdavActive() { return execAsync("systemctl is-active gravity-webdav").then(() => true).catch(() => false); }
// Redémarre WebDAV s'il tourne : fin des sessions en cache après un changement
// de liste, de mot de passe, de statut ou de suppression d'un compte.
async function refreshWebdavAuth() {
  try { if (fs.existsSync(WEBDAV_UNIT) && await webdavActive()) await execAsync("systemctl restart gravity-webdav"); } catch {}
}
// Idempotent, au démarrage du service : unité à jour (auth déléguée), ancien
// compte unique retiré, liste d'accès créée (vide), port 8081 réservé au réseau
// local. L'ancien compte (qui suivait le compte administrateur) n'est PAS
// converti en autorisation : l'accès se redonne explicitement.
async function ensureWebdavService() {
  try {
    if (!fs.existsSync(WEBDAV_UNIT) || !fs.existsSync(WEBDAV_AUTH)) return false;
    try { fs.chmodSync(WEBDAV_AUTH, 0o755); } catch {}
    let changed = false;
    if (fs.readFileSync(WEBDAV_UNIT, "utf8") !== webdavUnitText()) {
      fs.writeFileSync(WEBDAV_UNIT, webdavUnitText());
      await execAsync("systemctl daemon-reload");
      changed = true;
    }
    if (fs.existsSync(WEBDAV_OLD_ENV)) {
      fs.unlinkSync(WEBDAV_OLD_ENV);
      changed = true;
      console.log("WebDAV : ancien compte unique retiré — choisir les utilisateurs autorisés dans Paramètres > Services > WebDAV");
    }
    const access = loadServiceAccess();
    if (!Array.isArray(access.webdav)) { access.webdav = []; saveServiceAccess(access); }
    if (changed) await refreshWebdavAuth();
    await restrictWebdavFirewall();
    return changed;
  } catch (e) { console.error("Service WebDAV:", e.message); return false; }
}
// Le port 8081 n'est ouvert qu'aux adresses locales : WebDAV (HTTP + mot de passe de
// compte) ne doit pas être joignable depuis Internet si la box redirige le port.
async function restrictWebdavFirewall() { return restrictPortsToLan([{ port: "8081", proto: "tcp" }], "WebDAV"); }

app.get("/api/services/:svc/access", auth, async (req,res) => {
  const svc = req.params.svc;
  if (!ACCESS_SERVICES[svc]) return res.status(404).json({ error: "Service inconnu ou pas encore disponible" });
  try {
    const allowed = new Set(Array.isArray(loadServiceAccess()[svc]) ? loadServiceAccess()[svc] : []);
    const samba = svc === "smb" ? await sambaAccounts() : null;
    const users = (await listNasUsers()).map(u => ({
      ...u,
      allowed: allowed.has(u.username),
      ...(samba && !samba[u.username] ? { hint: "Pas encore de compte Samba : définissez son mot de passe dans l'application « Utilisateurs » pour qu'il puisse se connecter." } : {}),
    }));
    res.json({ service: svc, label: ACCESS_SERVICES[svc], users, notes: serviceNotes(svc) });
  } catch(e) { res.status(500).json({ error: e.message }); }
});
app.put("/api/services/:svc/access", auth, async (req,res) => {
  const svc = req.params.svc;
  if (!ACCESS_SERVICES[svc]) return res.status(404).json({ error: "Service inconnu ou pas encore disponible" });
  const wanted = req.body && req.body.users;
  if (!Array.isArray(wanted) || wanted.some(u => typeof u !== "string")) return res.status(400).json({ error: "Liste d'utilisateurs invalide" });
  try {
    const known = new Set((await listNasUsers()).map(u => u.username));
    const unknown = wanted.filter(u => !known.has(u));
    if (unknown.length) return res.status(400).json({ error: `Utilisateur inconnu : ${unknown[0]}` });
    const access = loadServiceAccess();
    const before = new Set(Array.isArray(access[svc]) ? access[svc] : []);
    access[svc] = [...new Set(wanted)].sort();
    saveServiceAccess(access);
    await applyServiceAccess(svc, [...before].filter(u => !access[svc].includes(u)));
    res.json({ ok: true, users: access[svc] });
  } catch(e) { res.status(500).json({ error: e.message }); }
});

// ── Comptes d'usine gravity/gravity et compte root ───────────────────────────
// L'ISO livre gravity/gravity (Linux = SSH, FTP, console, sudo ; Samba ; root
// aussi). Une fois le compte créé à la 1re configuration, ces identifiants ne
// doivent plus ouvrir aucun service. On ne touche un compte QUE si son mot de
// passe est encore exactement celui d'usine : un compte volontairement
// personnalisé n'est jamais verrouillé.
function shadowHash(user) {
  try {
    const line = fs.readFileSync("/etc/shadow","utf8").split("\n").find(l => l.startsWith(user + ":"));
    return (line && line.split(":")[1]) || "";
  } catch { return ""; }
}
// Le compte a un mot de passe utilisable (pas verrouillé "!", ni sans mot de passe "*")
function linuxHasPassword(user) { return shadowHash(user).startsWith("$"); }
function linuxPasswordIs(user, pw) {
  try {
    const hash = shadowHash(user);
    if (!hash.startsWith("$")) return false; // verrouillé ou sans mot de passe
    // crypt(3) via libcrypt (gère yescrypt, le défaut de Debian) ; le module
    // Python "crypt" n'existe plus à partir de Python 3.13, d'où ctypes.
    const code = [
      "import ctypes,sys",
      'l=ctypes.CDLL("libcrypt.so.1")',
      "l.crypt.restype=ctypes.c_char_p",
      "l.crypt.argtypes=[ctypes.c_char_p,ctypes.c_char_p]",
      "r=l.crypt(sys.argv[1].encode(),sys.argv[2].encode())",
      'print(r.decode() if r else "")',
    ].join("\n");
    return execFileSync("python3", ["-c", code, pw, hash], { timeout: 5000 }).toString().trim() === hash;
  } catch { return false; }
}
function smbPasswordIs(user, pw) {
  try {
    execFileSync("pdbedit", ["-L", "-u", user], { stdio: "ignore", timeout: 5000 }); // l'utilisateur Samba existe
    execFileSync("smbclient", ["-L", "//127.0.0.1", "-U", `${user}%${pw}`, "-g"], { stdio: "ignore", timeout: 8000 });
    return true;
  } catch { return false; }
}
// root ne doit plus partager un mot de passe avec la WebUI, Samba ou le compte
// admin : on verrouille son mot de passe (SSH root par mot de passe est déjà
// interdit) ; l'administration passe par le compte admin + sudo. Refusé si le
// compte admin n'est pas dans le groupe sudo (il n'y aurait alors plus aucun
// moyen d'administrer la machine). Récupération d'urgence : Live CD.
async function lockRootIfSafe(adminUser) {
  if (!adminUser) return false;
  const groups = (await execAsync(`id -nG ${sh(adminUser)}`).catch(() => ({ stdout: "" }))).stdout;
  if (!/(^|\s)sudo(\s|$)/.test(groups)) {
    console.error(`root non verrouillé : le compte ${adminUser} n'est pas dans le groupe sudo`);
    return false;
  }
  await execAsync("passwd -l root");
  return true;
}
async function neutralizeDefaultAccounts() {
  try {
    const c = getCreds();
    if (!c.valid || !fs.existsSync(WIZARD)) return;
    if (c.user !== "gravity" && linuxPasswordIs("gravity", "gravity")) {
      await execAsync("usermod -L gravity");
      console.log("Compte d'usine gravity/gravity verrouillé (SSH, FTP, console)");
    }
    if (linuxHasPassword("root") && linuxPasswordIs("root", "gravity") && await lockRootIfSafe(c.user)) {
      console.log("Mot de passe root d'usine : compte root verrouillé (administration par sudo)");
    }
    if (c.user !== "gravity" && smbPasswordIs("gravity", "gravity")) {
      await execAsync("smbpasswd -x gravity");
      console.log("Utilisateur Samba d'usine gravity/gravity supprimé");
    }
  } catch (e) { console.error("Comptes d'usine:", e.message); }
}
// Ancien format (mot de passe en clair dans /etc/gravity/credentials) : converti en
// hachage scrypt. Avant d'effacer le clair, root est verrouillé s'il partageait ce
// mot de passe (ancien assistant). Le hachage est vérifié avant d'écrire : en cas
// de doute le fichier reste intact (jamais de verrouillage accidentel).
async function migrateCredentialsHash() {
  try {
    const g = getCreds();
    if (!g.valid || g.plain == null) return false;
    const stored = await hashPassword(g.plain);
    if (!(await verifyPassword(g.plain, stored))) throw new Error("vérification du hachage échouée : fichier laissé en clair");
    if (g.user !== "root" && linuxHasPassword("root") && linuxPasswordIs("root", g.plain) && await lockRootIfSafe(g.user)) {
      console.log("Mot de passe root identique à celui de la WebUI : compte root verrouillé (administration par sudo)");
    }
    fs.writeFileSync(CREDS, `${g.user}\n${stored}\n`, { mode: 0o600 });
    fs.chmodSync(CREDS, 0o600);
    console.log("Mot de passe WebUI : stocké haché (scrypt), plus en clair");
    return true;
  } catch (e) { console.error("Hachage du mot de passe WebUI:", e.message); return false; }
}
// Ordre important : root utilise le mot de passe en clair, donc avant que le
// fichier soit converti.
// Les fichiers de service GravityOS copiés depuis Windows se retrouvaient exécutables et modifiables par
// tout le monde (systemd : « is marked executable / world-writable ») : un utilisateur local pouvait
// modifier un service lancé en root. Remis à 0644 (propriétaire root).
function fixUnitFilePermissions() {
  let changed = false;
  try {
    const dir = "/etc/systemd/system";
    const files = fs.readdirSync(dir).filter(f => /^gravity-.*\.service$/.test(f)).map(f => path.join(dir, f));
    const getty = path.join(dir, "getty@tty1.service.d", "override.conf");
    if (fs.existsSync(getty)) files.push(getty);
    for (const f of files) {
      const st = fs.lstatSync(f);
      if (!st.isFile()) continue;
      if (st.mode & 0o133) { fs.chmodSync(f, 0o644); changed = true; }
    }
  } catch (e) { console.error("Droits des fichiers de service :", e.message); }
  if (changed) execAsync("systemctl daemon-reload").catch(() => {});
  return changed;
}
async function migrateAccountsAtStartup() {
  await neutralizeDefaultAccounts();
  await migrateCredentialsHash();
  await ensureWebdavService();
  await ensureSharingServices();
  await restrictOtherServicesFirewall();
  removeFactoryNfsExports();
  setTimeout(() => { healAmpTmpNamespace(); }, 20000).unref();
  fixUnitFilePermissions();
  fixServiceUnitNamespace();
  setTimeout(() => { ensureComposeV2(); }, 30000).unref();
  setTimeout(() => { remountMissingVolumes(); }, 15000).unref();
  setInterval(() => { remountMissingVolumes(); }, 60000).unref();
}
// Mot de passe d'usine refusé pour le compte créé (sinon rien n'est neutralisé).
function isFactoryPassword(p) { return String(p ?? "").trim().toLowerCase() === "gravity"; }

app.get("/api/webdav/status", auth, async (req,res) => {
  try {
    const { stdout } = await execAsync("systemctl is-active gravity-webdav").catch(()=>({stdout:"inactive"}));
    const ip = (await execAsync("hostname -I 2>/dev/null").catch(()=>({stdout:"?"}))).stdout.trim().split(" ")[0];
    res.json({ active: stdout.trim()==="active", ip, port: 8081, ...(await serviceAccessSummary("webdav")) });
  } catch(e) { res.status(500).json({error:e.message}); }
});
app.post("/api/webdav/toggle", auth, async (req,res) => {
  try {
    const active = await webdavActive();
    if (!active) await ensureWebdavService(); // unité à jour avant de démarrer
    await execAsync(`systemctl ${active ? "stop" : "start"} gravity-webdav`);
    res.json({ok:true, running: !active});
  } catch(e) { res.status(500).json({error:e.message}); }
});

// ── DLNA (minidlna) — désactivé par défaut après installation ───────────────
app.get("/api/dlna/status", auth, async (req,res) => {
  try {
    const { stdout } = await execAsync("systemctl is-active minidlna").catch(()=>({stdout:"inactive"}));
    const ip = (await execAsync("hostname -I 2>/dev/null").catch(()=>({stdout:"?"}))).stdout.trim().split(" ")[0];
    res.json({ active: stdout.trim()==="active", ip });
  } catch(e) { res.status(500).json({error:e.message}); }
});
app.post("/api/dlna/toggle", auth, async (req,res) => {
  try {
    const { stdout } = await execAsync("systemctl is-active minidlna").catch(()=>({stdout:"inactive"}));
    const cmd = stdout.trim()==="active" ? "stop" : "start";
    await execAsync(`systemctl ${cmd} minidlna`);
    res.json({ok:true, running: cmd==="start"});
  } catch(e) { res.status(500).json({error:e.message}); }
});

// ── Reverse Proxy — façon Nginx Proxy Manager ────────────────────────────────
// (Domaines multiples, WebSockets, blocage exploits, cache assets, SSL
//  none/Let's Encrypt/custom, force SSL, HTTP/2, HSTS, emplacements
//  personnalisés, config Nginx avancée)
const NSITES = "/etc/nginx/sites-enabled";
const NAVAIL = "/etc/nginx/sites-available";
const PROXY_META = `${CFG}/proxy-hosts.json`;
function loadProxyMeta(){ try{ return JSON.parse(fs.readFileSync(PROXY_META,"utf8")); } catch{ return {}; } }
function saveProxyMeta(m){ fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(PROXY_META, JSON.stringify(m,null,2)); }

function proxyPassBlock(scheme,host,port,indent="        "){
  return `${indent}proxy_pass ${scheme}://${host}:${port};
${indent}proxy_set_header Host $host;
${indent}proxy_set_header X-Real-IP $remote_addr;
${indent}proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
${indent}proxy_set_header X-Forwarded-Proto $scheme;`;
}
function buildProxyConf(h){
  const names = h.domains.join(" ");
  const mainLoc = `    location / {
${proxyPassBlock(h.scheme||"http", h.forwardHost, h.forwardPort)}
${h.websockets ? `        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";\n` : ""}    }`;
  const exploits = h.blockExploits ? `
    location ~ /\\.(?!well-known) { deny all; }
    location ~* "(eval\\(|base64_(en|de)code|globals|encode|\\.\\./)" { deny all; }` : "";
  const cache = h.cacheAssets ? `
    location ~* \\.(jpg|jpeg|png|gif|ico|css|js|svg|woff2?|ttf)$ {
${proxyPassBlock(h.scheme||"http", h.forwardHost, h.forwardPort)}
        expires 7d;
        add_header Cache-Control "public";
    }` : "";
  const customLocs = (h.customLocations||[]).filter(l=>l.path&&l.host&&l.port).map(l=>`
    location ${l.path} {
${proxyPassBlock(l.scheme||"http", l.host, l.port)}
    }`).join("");
  const advanced = h.advanced ? `\n    ${h.advanced.split("\n").join("\n    ")}\n` : "";
  const hstsHdr = h.hsts ? `        add_header Strict-Transport-Security "max-age=63072000${h.hstsSubdomains?"; includeSubDomains":""}" always;\n` : "";

  // Let's Encrypt sans certificat (validation échouée, pas encore obtenu) :
  // ne référencer aucun fichier inexistant, sinon "nginx -t" échoue et bloque
  // toute modification / bascule d'hôte — on reste en HTTP simple.
  const leMissing = h.sslMode==="letsencrypt" && !fs.existsSync(`/etc/letsencrypt/live/${h.domains[0]}/fullchain.pem`);
  if ((h.sslMode!=="letsencrypt" && h.sslMode!=="custom") || leMissing) {
    return `server {
    listen 80;
    server_name ${names};
${mainLoc}
${exploits}${cache}${customLocs}${advanced}
}
`;
  }
  const certPath = h.sslMode==="custom" ? h.certPath : `/etc/letsencrypt/live/${h.domains[0]}/fullchain.pem`;
  const keyPath  = h.sslMode==="custom" ? h.keyPath  : `/etc/letsencrypt/live/${h.domains[0]}/privkey.pem`;
  const httpBlock = `server {
    listen 80;
    server_name ${names};
    ${h.forceSsl ? `location / { return 301 https://$host$request_uri; }` : mainLoc}
}
`;
  const httpsBlock = `server {
    listen 443 ssl${h.http2?" http2":""};
    server_name ${names};
    ssl_certificate ${certPath};
    ssl_certificate_key ${keyPath};
${hstsHdr}${mainLoc}
${exploits}${cache}${customLocs}${advanced}
}
`;
  return httpBlock + "\n" + httpsBlock;
}

// Le certificat existe réellement sur le disque (état réel, pas le mode configuré)
// Date d'expiration (ISO) du certificat, ou null s'il est absent/illisible
function proxyCertExpiry(h) {
  try {
    const f = h.sslMode==="letsencrypt" ? `/etc/letsencrypt/live/${h.domains[0]}/fullchain.pem` : h.sslMode==="custom" ? h.certPath : null;
    if (!f || !fs.existsSync(f)) return null;
    return new Date(new crypto.X509Certificate(fs.readFileSync(f)).validTo).toISOString();
  } catch { return null; }
}
function proxyCertExists(h) {
  try {
    if (h.sslMode==="letsencrypt") return fs.existsSync(`/etc/letsencrypt/live/${h.domains[0]}/fullchain.pem`);
    if (h.sslMode==="custom") return !!h.certPath && fs.existsSync(h.certPath);
  } catch {}
  return false;
}
// Lance certbot puis, si le certificat est obtenu, réécrit le vhost avec le
// bloc HTTPS (directement, sans rappel HTTP authentifié : un appel curl
// silencieux qui échouait laissait "Hôte HTTPS actif ✓" affiché à tort).
function startLetsEncrypt(fn, h) {
  const emailArg = h.letsencryptEmail ? `-m ${sh(h.letsencryptEmail)}` : "--register-unsafely-without-email";
  const domainArgs = h.domains.map(d=>`-d ${sh(d)}`).join(" ");
  return runJob(`certbot certonly --nginx --non-interactive --agree-tos ${emailArg} ${domainArgs} 2>&1`, (ok) => {
    if (!ok) return;
    try {
      fs.writeFileSync(path.join(NAVAIL,fn), buildProxyConf(h));
      execAsync("nginx -t && systemctl reload nginx").catch(e => console.error("Reload nginx après certificat:", e.message));
    } catch (e) { console.error("Finalisation SSL échouée:", e.message); }
  });
}

function proxyIsActive(fn) {
  try { return fs.lstatSync(path.join(NSITES,fn)).isSymbolicLink(); } catch { return false; }
}
function proxyEnable(fn) {
  const link = path.join(NSITES,fn);
  try { fs.unlinkSync(link); } catch {}
  fs.symlinkSync(path.join(NAVAIL,fn), link);
}
function proxyDisable(fn) {
  try { fs.unlinkSync(path.join(NSITES,fn)); } catch {}
}

function nginxAvailable() { return fs.existsSync(NAVAIL) && fs.existsSync(NSITES); }

// Accès à la WebUI par nginx sur le port 80 (hôte par défaut : adresse IP,
// nom d'hôte, domaine sans proxy configuré). nginx.conf inclut ce dossier
// AVANT sites-enabled ; le fichier est entièrement géré ici.
//  - Réseau local (RFC 1918, loopback, lien local, CGNAT/Tailscale, IPv6
//    locale) : la WebUI est toujours servie.
//  - Extérieur : WebUI servie seulement si "Accès externe" est activé ;
//    sinon une page "Welcome to nginx!" ("return 200" inline : aucun fichier
//    statique servi, règle "Nginx = proxy-only").
// HTTPS : handshake refusé sur l'hôte par défaut (pas de certificat requis).
const PROXY_EXTERNAL_META = `${CFG}/proxy-external.json`;
const NGINX_DEFAULT_DIR = "/etc/nginx/gravity-default.d";
const NGINX_DEFAULT_CONF = `${NGINX_DEFAULT_DIR}/default.conf`;
function loadExternalAccess(){ try{ return !!JSON.parse(fs.readFileSync(PROXY_EXTERNAL_META,"utf8")).enabled; } catch{ return false; } }
// Certificat auto-signé pour l'hôte par défaut en HTTPS (accès externe par IP
// ou domaine sans proxy). Sans HTTPS, le mot de passe et le cookie de session
// circulent en clair sur Internet. Pour un certificat de confiance, créer un
// hôte proxy avec Let's Encrypt (ce hôte prend le pas sur celui-ci).
const TLS_DIR = `${CFG}/tls`;
const TLS_CERT = `${TLS_DIR}/selfsigned.crt`;
const TLS_KEY = `${TLS_DIR}/selfsigned.key`;
function ensureSelfSignedCert(){
  if (fs.existsSync(TLS_CERT) && fs.existsSync(TLS_KEY)) return true;
  try {
    fs.mkdirSync(TLS_DIR, { recursive:true, mode:0o700 });
    const cn = (os.hostname() || "gravity-nas").replace(/[^a-zA-Z0-9-]/g,"") || "gravity-nas";
    execSync(`openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 -keyout ${sh(TLS_KEY)} -out ${sh(TLS_CERT)} -subj ${sh("/CN="+cn)} -addext ${sh(`subjectAltName=DNS:${cn},DNS:${cn}.local`)} 2>&1`);
    fs.chmodSync(TLS_KEY, 0o600);
    return true;
  } catch (e) { console.error("Certificat HTTPS auto-signé:", e.message); return false; }
}
function buildDefaultHostConf(externalAccess){
  const page = `<!DOCTYPE html>
<html>
<head>
<title>Welcome to nginx!</title>
<style>
html { color-scheme: light dark; }
body { width: 35em; margin: 0 auto; font-family: Tahoma, Verdana, Arial, sans-serif; }
</style>
</head>
<body>
<h1>Welcome to nginx!</h1>
<p>If you see this page, the reverse proxy is installed and working. Further configuration is required.</p>
<p><em>Thank you for using nginx.</em></p>
</body>
</html>
`;
  // Accès externe actif => HTTPS obligatoire : sans certificat on retombe sur
  // le mode "désactivé" (jamais d'identifiants en clair sur Internet).
  const https = !!externalAccess && ensureSelfSignedCert();
  const uiPort = process.env.GRAVITY_PORT || 4000;
  const proxy = `        proxy_pass http://127.0.0.1:${uiPort};
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600;
        proxy_connect_timeout 10;
        proxy_send_timeout 3600;`;
  const guard80 = https
    ? `        if ($gravity_lan = 0) {
            return 301 https://$host$request_uri;
        }
`
    : `        if ($gravity_lan = 0) {
            return 200 '${page}';
        }
`;
  const server443 = https
    ? `server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_certificate ${TLS_CERT};
    ssl_certificate_key ${TLS_KEY};
    location / {
${proxy}
    }
}
`
    : `server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_reject_handshake on;
}
`;
  return `# Géré par GravityOS (Paramètres > Proxy inversé) — ne pas modifier à la main
geo $gravity_lan {
    default 0;
    127.0.0.0/8 1;
    10.0.0.0/8 1;
    172.16.0.0/12 1;
    192.168.0.0/16 1;
    169.254.0.0/16 1;
    100.64.0.0/10 1;
    ::1/128 1;
    fc00::/7 1;
    fe80::/10 1;
}
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    location / {
        default_type text/html;
${guard80}${proxy}
    }
}
${server443}`;
}
function writeDefaultHostConf(externalAccess){
  fs.mkdirSync(NGINX_DEFAULT_DIR,{recursive:true});
  fs.writeFileSync(NGINX_DEFAULT_CONF, buildDefaultHostConf(externalAccess));
}
// Recrée le fichier s'il manque ou a dérivé (réglage, port) et recharge
// nginx ; si la config est invalide, l'ancien fichier est restauré.
async function syncDefaultHostConf(){
  try {
    if (!nginxAvailable()) return;
    const want = buildDefaultHostConf(loadExternalAccess());
    let have = null; try { have = fs.readFileSync(NGINX_DEFAULT_CONF,"utf8"); } catch {}
    if (have === want) return;
    fs.mkdirSync(NGINX_DEFAULT_DIR,{recursive:true});
    fs.writeFileSync(NGINX_DEFAULT_CONF, want);
    try { await execAsync("nginx -t && systemctl reload nginx"); }
    catch (e) { if (have===null) fs.rmSync(NGINX_DEFAULT_CONF,{force:true}); else fs.writeFileSync(NGINX_DEFAULT_CONF, have); throw e; }
  } catch (e) { console.error("Hôte nginx par défaut:", e.message); }
}
// Ancien nginx.conf de l'ISO : un bloc default_server proxifiait TOUT vers la
// WebUI, sans jamais lire gravity-default.d — le réglage "Accès externe" n'y
// changeait donc rien. Migré ici au démarrage du service (idempotent) plutôt
// que par le seul script de mise à jour, qui exige deux clics pour appliquer
// un correctif système. Sauvegarde + "nginx -t", restauration si invalide.
const NGINX_MAIN_CONF = "/etc/nginx/nginx.conf";
async function migrateLegacyNginxConf(){
  try {
    if (!nginxAvailable()) return;
    const cur = fs.readFileSync(NGINX_MAIN_CONF,"utf8");
    const lines = cur.split("\n");
    const start = lines.findIndex(l => l.includes("proxy TOUT vers Node"));
    const end = lines.findIndex((l,i) => i>start && l.includes("Vhosts proxy personnalis"));
    if (start<0 || end<0) return;
    writeDefaultHostConf(loadExternalAccess());
    fs.writeFileSync(`${NGINX_MAIN_CONF}.gravity-bak`, cur);
    fs.writeFileSync(NGINX_MAIN_CONF, [...lines.slice(0,start), "    include /etc/nginx/gravity-default.d/*.conf;", "", ...lines.slice(end)].join("\n"));
    try { await execAsync("nginx -t && systemctl reload nginx"); console.log("nginx.conf migré : hôte par défaut géré par la WebUI"); }
    catch (e) { fs.writeFileSync(NGINX_MAIN_CONF, cur); throw e; }
  } catch (e) { console.error("Migration nginx.conf:", e.message); }
}
migrateLegacyNginxConf().then(syncDefaultHostConf);

app.get("/api/proxy/external-access", auth, (req,res) => {
  res.json({ enabled: loadExternalAccess(), available: nginxAvailable() });
});
app.put("/api/proxy/external-access", auth, async (req,res) => {
  if (!nginxAvailable()) return res.status(503).json({error:"Nginx n'est pas installé sur cette machine (environnement de test) — cette fonctionnalité s'applique réellement sur un vrai NAS GravityOS."});
  const enabled = !!req.body.enabled;
  if (enabled && !ensureSelfSignedCert()) return res.status(500).json({error:"Impossible de générer le certificat HTTPS (openssl) — l'accès externe exige le HTTPS."});
  let previous = null; try { previous = fs.readFileSync(NGINX_DEFAULT_CONF,"utf8"); } catch {}
  try {
    writeDefaultHostConf(enabled);
    await execAsync("nginx -t && systemctl reload nginx");
    fs.mkdirSync(CFG,{recursive:true});
    fs.writeFileSync(PROXY_EXTERNAL_META, JSON.stringify({enabled},null,2));
    res.json({ok:true, enabled});
  } catch(e) {
    try { if (previous===null) fs.rmSync(NGINX_DEFAULT_CONF,{force:true}); else fs.writeFileSync(NGINX_DEFAULT_CONF, previous); } catch {}
    res.status(500).json({error:e.message});
  }
});

app.get("/api/proxy/hosts", auth, (req,res) => {
  try {
    const meta = loadProxyMeta();
    const files = fs.readdirSync(NAVAIL).filter(f=>f!=="default"&&f!=="gravity-fallback");
    res.json(files.map(f => {
      const m = meta[f] || {domains:[f],forwardHost:"?",forwardPort:"",sslMode:"none"};
      return { name:f, active: proxyIsActive(f), ...m, sslActive: proxyCertExists(m), sslExpires: proxyCertExpiry(m) };
    }));
  } catch { res.json([]); }
});

app.post("/api/proxy/hosts", auth, async (req,res) => {
  if (!nginxAvailable()) return res.status(503).json({error:"Nginx n'est pas installé sur cette machine (environnement de test) — cette fonctionnalité s'applique réellement sur un vrai NAS GravityOS."});
  const h = req.body;
  if (!Array.isArray(h.domains) || !h.domains.length || !h.forwardHost || !h.forwardPort)
    return res.status(400).json({error:"Au moins un domaine, un hôte et un port de destination sont requis"});
  const fn = h.domains[0].replace(/[^a-zA-Z0-9.-]/g,"_");
  try {
    if (h.sslMode==="letsencrypt") {
      // 1) vhost HTTP simple d'abord, requis pour la validation ACME (webroot via le / existant)
      fs.writeFileSync(path.join(NAVAIL,fn), buildProxyConf({...h, sslMode:"none"}));
      proxyEnable(fn);
      await execAsync("nginx -t && systemctl reload nginx");
      const meta = loadProxyMeta(); meta[fn]=h; saveProxyMeta(meta);
      const jobId = startLetsEncrypt(fn, h);
      return res.json({ok:true, jobId, name:fn});
    }
    fs.writeFileSync(path.join(NAVAIL,fn), buildProxyConf(h));
    proxyEnable(fn);
    await execAsync("nginx -t && systemctl reload nginx");
    const meta = loadProxyMeta(); meta[fn]=h; saveProxyMeta(meta);
    res.json({ok:true, name:fn});
  } catch(e){ res.status(500).json({error:"Erreur Nginx : "+e.message}); }
});

// Réécrit le vhost avec le bloc HTTPS complet une fois le certificat Let's Encrypt obtenu
app.post("/api/proxy/hosts/:name/finalize-ssl", auth, async (req,res) => {
  try {
    const meta = loadProxyMeta();
    const h = meta[req.params.name];
    if (!h) return res.status(404).json({error:"Hôte introuvable"});
    fs.writeFileSync(path.join(NAVAIL,req.params.name), buildProxyConf(h));
    await execAsync("nginx -t && systemctl reload nginx");
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:"Erreur Nginx : "+e.message}); }
});

// Édition d'un hôte existant (même nom de fichier tant que le 1er domaine ne change pas)
app.put("/api/proxy/hosts/:name", auth, async (req,res) => {
  const h = req.body;
  const fn = req.params.name;
  if (!fs.existsSync(path.join(NAVAIL,fn))) return res.status(404).json({error:"Hôte introuvable"});
  if (!Array.isArray(h.domains) || !h.domains.length || !h.forwardHost || !h.forwardPort)
    return res.status(400).json({error:"Au moins un domaine, un hôte et un port de destination sont requis"});
  try {
    fs.writeFileSync(path.join(NAVAIL,fn), buildProxyConf(h));
    if (proxyIsActive(fn)) await execAsync("nginx -t && systemctl reload nginx");
    const meta = loadProxyMeta(); meta[fn]=h; saveProxyMeta(meta);
    // Let's Encrypt configuré mais certificat absent (demande précédente
    // échouée) : on relance la demande à l'enregistrement.
    if (h.sslMode==="letsencrypt" && !proxyCertExists(h)) return res.json({ok:true, jobId:startLetsEncrypt(fn, h)});
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:"Erreur Nginx : "+e.message}); }
});

app.post("/api/proxy/hosts/:name/toggle", auth, async (req,res) => {
  const fn = req.params.name;
  if (!fs.existsSync(path.join(NAVAIL,fn))) return res.status(404).json({error:"Hôte introuvable"});
  try {
    const active = !!req.body.active;
    if (active) proxyEnable(fn); else proxyDisable(fn);
    await execAsync("nginx -t && systemctl reload nginx");
    res.json({ok:true, active});
  } catch(e){ res.status(500).json({error:"Erreur Nginx : "+e.message}); }
});

app.delete("/api/proxy/hosts/:n", auth, async (req,res) => {
  try {
    proxyDisable(req.params.n);
    try { fs.unlinkSync(path.join(NAVAIL,req.params.n)); } catch {}
    const meta = loadProxyMeta(); delete meta[req.params.n]; saveProxyMeta(meta);
    await execAsync("systemctl reload nginx");
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// Certificat custom : cert + clé collés en texte (pas d'upload multipart dans ce projet)
app.post("/api/proxy/custom-cert", auth, (req,res) => {
  const { name, cert, key } = req.body;
  if (!name || !cert || !key) return res.status(400).json({error:"Certificat et clé requis"});
  try {
    const dir = "/etc/nginx/custom-certs";
    fs.mkdirSync(dir,{recursive:true, mode:0o700});
    const safe = name.replace(/[^a-zA-Z0-9_-]/g,"");
    fs.writeFileSync(path.join(dir,safe+".crt"), cert);
    fs.writeFileSync(path.join(dir,safe+".key"), key, {mode:0o600});
    res.json({ok:true, certPath:path.join(dir,safe+".crt"), keyPath:path.join(dir,safe+".key")});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  VMs
// ══════════════════════════════════════════════════════════════════════════════
// LC_ALL=C forcé : sous la locale fr_FR.UTF-8 par défaut de GravityOS,
// "virsh dominfo" traduit ses libellés ("CPU :" au lieu de "CPU(s):", etc.)
// — cassait silencieusement le parsing regex de vcpus/memMB dans GET
// /api/vms depuis le début (jamais remarqué : "?"/"—" affichés sans erreur),
// même famille de bug que le "Listing..." d'apt corrigé plus tôt.
// "2>/dev/null" jetait le vrai message d'erreur de virsh — un échec ne
// remontait alors que "Command failed: virsh ... start 'x'" sans aucune
// explication (bug signalé par l'utilisateur : VM refusant de démarrer
// sans qu'on puisse savoir pourquoi). stderr est maintenant conservé et
// remonté dans l'erreur pour que les endpoints renvoient un message
// diagnosticable — les appelants qui attendent un échec silencieux
// utilisent déjà .catch(), donc rien ne change pour eux.
async function virsh(cmd) {
  try {
    const { stdout } = await execAsync(`LC_ALL=C virsh --connect qemu:///system ${cmd}`);
    return stdout.trim();
  } catch (e) {
    throw new Error((e.stderr || "").trim() || e.message);
  }
}

// Interface physique principale du NAS (celle de la route par défaut) —
// utilisée pour le mode réseau "pont direct" d'une VM (macvtap), qui la
// place directement sur le même sous-réseau que le NAS plutôt que sur le
// réseau NAT isolé de libvirt (192.168.122.0/24 par défaut, jamais joignable
// depuis le reste du LAN sans redirection de port) — signalé comme
// surprenant par un utilisateur ("l'IP de la VM n'est pas dans le même
// sous-réseau que le NAS").
async function primaryIface() {
  try {
    const { stdout } = await execAsync("ip route show default 2>/dev/null");
    return (stdout.match(/dev (\S+)/) || [])[1] || null;
  } catch { return null; }
}
// "__bridge__" est un identifiant réservé (jamais un vrai nom de réseau
// libvirt) qui sélectionne le mode pont direct plutôt qu'un réseau NAT.
const BRIDGE_NETWORK_ID = "__bridge__";
async function buildInterfaceXml(network) {
  if (network === BRIDGE_NETWORK_ID) {
    const iface = await primaryIface();
    if (!iface) throw new Error("Interface réseau physique introuvable — pont direct impossible");
    return `<interface type='direct'><source dev='${iface}' mode='bridge'/><model type='virtio'/></interface>`;
  }
  return `<interface type='network'><source network='${network || "default"}'/><model type='e1000'/></interface>`;
}

// Stats CPU/RAM en direct pour une VM en cours d'exécution (2 échantillons
// de cpu.time à 300ms d'écart pour un %CPU instantané, RSS réel via dommemstat)
async function vmLiveStat(name){
  try {
    const [mem, cpu1] = await Promise.all([
      execAsync(`virsh --connect qemu:///system dommemstat ${sh(name)} 2>/dev/null`),
      execAsync(`virsh --connect qemu:///system domstats ${sh(name)} --cpu-total 2>/dev/null`)
    ]);
    const rssKB = parseInt((mem.stdout.match(/rss\s+(\d+)/)||[])[1] || 0);
    const cpuTime1 = parseInt((cpu1.stdout.match(/cpu\.time=(\d+)/)||[])[1] || 0);
    await new Promise(r=>setTimeout(r,300));
    const {stdout:cpu2raw} = await execAsync(`virsh --connect qemu:///system domstats ${sh(name)} --cpu-total 2>/dev/null`);
    const cpuTime2 = parseInt((cpu2raw.match(/cpu\.time=(\d+)/)||[])[1] || 0);
    const cpuPct = Math.max(0, Math.min(999, ((cpuTime2-cpuTime1)/(300*1e6))*100));
    return { memUsedMB: rssKB ? Math.round(rssKB/1024) : null, cpuPct: Math.round(cpuPct*10)/10 };
  } catch { return { memUsedMB:null, cpuPct:null }; }
}

// IP d'une VM — la source par défaut ("lease") ne fonctionne que pour le
// réseau NAT géré par libvirt (bail dnsmasq) : une VM en pont direct
// (macvtap, voir buildInterfaceXml) obtient son IP du DHCP du LAN, invisible
// à libvirt, donc toujours vide sans repli. --source arp (table ARP/voisinage
// de l'hôte) est le seul moyen sans agent invité installé dans la VM — n'a
// une valeur qu'après que la VM ait déjà émis du trafic sur le réseau
// (rien d'instantané au premier démarrage, contrairement au bail DHCP).
async function vmIp(name){
  for (const source of ["lease", "arp"]) {
    try {
      const {stdout} = await execAsync(`virsh --connect qemu:///system domifaddr ${sh(name)} --source ${source} 2>/dev/null`);
      const m = stdout.match(/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/\d+/);
      if (m) return m[1];
    } catch {}
  }
  return null;
}
// Une VM en pont direct (macvtap) n'est pas joignable depuis l'hôte lui-même
// (limite du noyau : "No route to host"), donc ni par le proxy inversé du NAS
// (502 Bad Gateway) ni par ses tâches. Contournement standard : une interface
// macvlan en mode bridge sur la même interface physique, avec une route /32
// vers chaque VM en pont direct qui tourne. Adresse source : la première IP
// libre du sous-réseau en partant de .250. Resynchronisé toutes les 60 s
// (VM démarrées/arrêtées, IP changée).
const VMLINK_IF = "gravity-vmlink";
let vmLinkSrc = null;
async function syncHostVmLink() {
  try {
    const iface = await primaryIface();
    if (!iface) return;
    const { stdout } = await execAsync("virsh --connect qemu:///system list --name 2>/dev/null");
    const ips = [];
    // Dernière IP connue de chaque VM : après un redémarrage du NAS, la table
    // ARP est vide et vmIp() ne trouve rien tant que la VM n'a pas émis de
    // trafic — la route n'était alors jamais recréée (502 sur le proxy).
    const KNOWN_FILE = `${CFG}/vmlink-ips.json`;
    let known = {};
    try { known = JSON.parse(fs.readFileSync(KNOWN_FILE, "utf8")); } catch {}
    let hasDirectVm = false, knownChanged = false;
    for (const n of stdout.split(String.fromCharCode(10)).map(x => x.trim()).filter(Boolean)) {
      const xml = await virsh(`dumpxml ${sh(n)}`);
      if (!/<interface type='direct'>/.test(xml)) continue;
      hasDirectVm = true;
      const ip = await vmIp(n);
      if (ip && known[n] !== ip) { known[n] = ip; knownChanged = true; }
      if (ip || known[n]) ips.push(ip || known[n]);
    }
    if (!hasDirectVm) return;
    if (knownChanged) { try { fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(KNOWN_FILE, JSON.stringify(known)); } catch {} }
    // Hôtes cibles du proxy inversé sur le même réseau local : routés aussi
    // par la liaison (sans risque pour un autre appareil du LAN), pour que le
    // proxy fonctionne même si l'IP de la VM n'est pas encore connue.
    try {
      const nasAddr = (await execAsync(`ip -4 -o addr show dev ${sh(iface)} 2>/dev/null`)).stdout.match(/inet (\d+\.\d+\.\d+)\.(\d+)/);
      if (nasAddr) {
        for (const h of Object.values(loadProxyMeta())) {
          const m = String(h?.forwardHost || "").match(/^(\d+\.\d+\.\d+)\.(\d+)$/);
          if (m && m[1] === nasAddr[1] && m[2] !== nasAddr[2] && !ips.includes(h.forwardHost)) ips.push(h.forwardHost);
        }
      }
    } catch {}
    if (!ips.length) return;
    const links = (await execAsync("ip -o link show 2>/dev/null")).stdout;
    if (!links.includes(`${VMLINK_IF}:`)) await execAsync(`ip link add ${VMLINK_IF} link ${sh(iface)} type macvlan mode bridge`);
    let addr = (await execAsync(`ip -4 -o addr show dev ${VMLINK_IF} 2>/dev/null`).catch(() => ({stdout:""}))).stdout.match(/inet (\d+\.\d+\.\d+\.\d+)/);
    if (!addr) {
      const main = (await execAsync(`ip -4 -o addr show dev ${sh(iface)} 2>/dev/null`)).stdout.match(/inet (\d+\.\d+\.\d+)\.(\d+)/);
      if (!main) return;
      let src = null;
      for (let last = 250; last > 200 && !src; last--) {
        const cand = `${main[1]}.${last}`;
        try { await execAsync(`ping -c1 -W1 ${cand} >/dev/null 2>&1`); } catch { src = cand; }
      }
      if (!src) return;
      await execAsync(`ip addr add ${src}/32 dev ${VMLINK_IF}`);
      vmLinkSrc = src;
    } else vmLinkSrc = addr[1];
    await execAsync(`ip link set ${VMLINK_IF} up`);
    for (const ip of ips) await execAsync(`ip route replace ${ip}/32 dev ${VMLINK_IF} src ${vmLinkSrc}`);
  } catch {}
}
setTimeout(syncHostVmLink, 10000).unref();
setInterval(syncHostVmLink, 60000).unref();

// Taille virtuelle du disque principal (Go) — lu via qemu-img sur le fichier
// qcow2 attaché, indépendant de l'état running/stopped de la VM
async function vmDiskGB(name){
  try {
    const {stdout} = await execAsync(`virsh --connect qemu:///system domblklist ${sh(name)} --details 2>/dev/null`);
    const line = stdout.split("\n").find(l=>/\bdisk\b/.test(l));
    const diskPath = line?.trim().split(/\s+/).pop();
    if(!diskPath || !fs.existsSync(diskPath)) return null;
    const {stdout:info} = await execAsync(`qemu-img info -U --output=json ${sh(diskPath)} 2>/dev/null`);
    const j = JSON.parse(info);
    return j["virtual-size"] ? Math.round(j["virtual-size"]/(1024**3)) : null;
  } catch { return null; }
}

// Réseau/ISO/USB actuels d'une VM — lus depuis dumpxml pour pré-remplir
// l'assistant d'édition avec l'état réel plutôt que de deviner à partir des
// seuls paramètres de création (une VM peut avoir été éditée depuis).
async function vmDevicesFromXml(name) {
  try {
    const xml = await virsh(`dumpxml ${sh(name)}`);
    const network = /<interface type='direct'>/.test(xml)
      ? BRIDGE_NETWORK_ID
      : (xml.match(/<interface type='network'>[\s\S]*?<source network='([^']*)'/)||[])[1] || null;
    const iso = (xml.match(/<disk type='file' device='cdrom'>[\s\S]*?<source file='([^']*)'/)||[])[1] || null;
    const usbDevices = [...xml.matchAll(/<hostdev mode='subsystem' type='usb'[^>]*>[\s\S]*?<vendor id='0x([0-9a-fA-F]{4})'\/>[\s\S]*?<product id='0x([0-9a-fA-F]{4})'\/>[\s\S]*?<\/hostdev>/g)]
      .map(m => `${m[1]}:${m[2]}`);
    const bios = /<loader readonly='yes' type='pflash'>/.test(xml) ? "uefi" : "legacy";
    return { network, iso, usbDevices, bios };
  } catch { return { network:null, iso:null, usbDevices:[], bios:"legacy" }; }
}

app.get("/api/vms", auth, async (req,res) => {
  if (isLive()) return res.json({isLive:true,vms:[],message:"KVM indisponible en Live CD — installez GravityOS sur disque"});
  try {
    const raw = await virsh("list --all");
    const vms = raw.split("\n").slice(2).filter(Boolean).map(l=>{const p=l.trim().split(/\s{2,}/);return{id:p[0],name:p[1],state:p[2]};}).filter(v=>v.name);
    const detailed = await Promise.all(vms.map(async vm=>{
      let d = vm;
      try{const i=await virsh(`dominfo ${vm.name}`);d={...vm,autostart:/Autostart:\s+enable/i.test(i),vcpus:(i.match(/CPU\(s\):\s+(\d+)/)||[])[1]||"?",memMB:Math.round(parseInt((i.match(/Max memory:\s+(\d+)/)||[])[1]||0)/1024)};}catch{}
      const diskGB = await vmDiskGB(vm.name);
      if (diskGB!=null) d = { ...d, diskGB };
      if (loadExternalDisks()[vm.name]) d = { ...d, diskExternal: true };
      const devices = await vmDevicesFromXml(vm.name);
      d = { ...d, ...devices };
      if (vm.state?.includes("running")) {
        const [live, ip] = await Promise.all([vmLiveStat(vm.name), vmIp(vm.name)]);
        d = { ...d, ...live, ip };
      }
      return d;
    }));
    res.json({isLive:false,vms:detailed});
  } catch(e) { res.json({isLive:false,vms:[],error:e.message}); }
});
// Registre des disques de VM "en place" — un disque importé sans copie
// (voir POST /api/vms, importInPlace) reste le fichier original de
// l'utilisateur, jamais une copie possédée par la VM. DELETE /api/vms/:n
// consulte ce registre pour ne JAMAIS effacer ce fichier, contrairement au
// comportement normal (le disque d'une VM est toujours supprimé avec elle) —
// décision explicite de l'utilisateur après qu'on l'ait prévenu du risque.
const VM_EXTERNAL_DISKS_FILE = `${CFG}/vm-external-disks.json`;
function loadExternalDisks(){ try{ return JSON.parse(fs.readFileSync(VM_EXTERNAL_DISKS_FILE,"utf8")); } catch { return {}; } }
function setExternalDisk(vmName, diskPath){
  const all = loadExternalDisks();
  all[vmName] = diskPath;
  fs.mkdirSync(CFG,{recursive:true});
  fs.writeFileSync(VM_EXTERNAL_DISKS_FILE, JSON.stringify(all,null,2));
}
function clearExternalDisk(vmName){
  const all = loadExternalDisks();
  if (Object.prototype.hasOwnProperty.call(all, vmName)) {
    delete all[vmName];
    fs.mkdirSync(CFG,{recursive:true});
    fs.writeFileSync(VM_EXTERNAL_DISKS_FILE, JSON.stringify(all,null,2));
  }
}

// ── Catalogue de systèmes à télécharger (assistant de création de VM) ────────
// L'URL exacte est résolue au moment du téléchargement (les versions
// ponctuelles changent : ubuntu-24.04.4, debian-13.7.0...) en lisant les
// index officiels — rien de figé dans le code hormis les dépôts.
async function fetchText(url, ms = 20000) {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), ms);
  try {
    const r = await fetch(url, { signal: ctrl.signal, redirect: "follow", headers: { "User-Agent": "GravityOS" } });
    if (!r.ok) throw new Error(`HTTP ${r.status} sur ${new URL(url).host}`);
    return await r.text();
  } finally { clearTimeout(timer); }
}
const byVersion = (a, b) => a.localeCompare(b, undefined, { numeric: true });
function lastMatch(text, re) {
  const found = [...text.matchAll(re)].map(m => m[1]);
  if (!found.length) throw new Error("Aucune image trouvée dans l'index du dépôt");
  return found.sort(byVersion).pop();
}
const OS_CATALOG = [
  { id: "ubuntu-server", name: "Ubuntu Server", version: "24.04 LTS", kind: "iso", sizeGB: 2.6, ram: 2048, diskGB: 25, cpus: 2, bios: "uefi",
    host: "releases.ubuntu.com", description: "Serveur sans interface, idéal pour Docker",
    async resolve() { const f = lastMatch(await fetchText("https://releases.ubuntu.com/24.04/SHA256SUMS"), /\*(ubuntu-24\.04\.\d+-live-server-amd64\.iso)/g); return { url: `https://releases.ubuntu.com/24.04/${f}` }; } },
  { id: "ubuntu-desktop", name: "Ubuntu Desktop", version: "24.04 LTS", kind: "iso", sizeGB: 6.0, ram: 4096, diskGB: 40, cpus: 4, bios: "uefi",
    host: "releases.ubuntu.com", description: "Bureau complet, pour un poste virtuel",
    async resolve() { const f = lastMatch(await fetchText("https://releases.ubuntu.com/24.04/SHA256SUMS"), /\*(ubuntu-24\.04\.\d+-desktop-amd64\.iso)/g); return { url: `https://releases.ubuntu.com/24.04/${f}` }; } },
  { id: "debian", name: "Debian", version: "13 « Trixie »", kind: "iso", sizeGB: 0.8, ram: 1024, diskGB: 20, cpus: 2, bios: "uefi",
    host: "cdimage.debian.org", description: "Stable et léger (installation par le réseau)",
    async resolve() { const f = lastMatch(await fetchText("https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/SHA256SUMS"), /^\S+\s+(debian-\d+\.\d+\.\d+-amd64-netinst\.iso)$/gm); return { url: `https://cdimage.debian.org/debian-cd/current/amd64/iso-cd/${f}` }; } },
  { id: "fedora", name: "Fedora Workstation", version: "dernière version", kind: "iso", sizeGB: 2.3, ram: 4096, diskGB: 40, cpus: 4, bios: "uefi",
    host: "download.fedoraproject.org", description: "Bureau GNOME récent",
    async resolve() {
      const base = "https://download.fedoraproject.org/pub/fedora/linux/releases/";
      const rel = lastMatch(await fetchText(base), /href="(\d+)\/"/g);
      const dir = `${base}${rel}/Workstation/x86_64/iso/`;
      const f = lastMatch(await fetchText(dir), /href="(Fedora-Workstation-Live-[^"]*\.x86_64\.iso)"/g);
      return { url: dir + f };
    } },
  { id: "mint", name: "Linux Mint", version: "Cinnamon", kind: "iso", sizeGB: 2.8, ram: 4096, diskGB: 40, cpus: 4, bios: "uefi",
    host: "mirrors.kernel.org", description: "Simple pour débuter sur Linux",
    async resolve() {
      const base = "https://mirrors.edge.kernel.org/linuxmint/stable/";
      const v = lastMatch(await fetchText(base), /href="(\d+(?:\.\d+)?)\/"/g);
      return { url: `${base}${v}/linuxmint-${v}-cinnamon-64bit.iso` };
    } },
  { id: "haos", name: "Home Assistant OS", version: "dernière version", kind: "qcow2", sizeGB: 0.6, ram: 2048, diskGB: 32, cpus: 2, bios: "uefi",
    host: "github.com/home-assistant", description: "Domotique : aucune installation à faire", shortcutPort: 8123,
    async resolve() {
      const r = await fetch("https://api.github.com/repos/home-assistant/operating-system/releases/latest", { headers: { "User-Agent": "GravityOS", "Accept": "application/vnd.github+json" } });
      if (!r.ok) throw new Error(`GitHub : HTTP ${r.status}`);
      const asset = ((await r.json()).assets || []).find(a => /^haos_ova-.*\.qcow2\.xz$/.test(a.name));
      if (!asset) throw new Error("Image QCOW2 de Home Assistant OS introuvable dans la dernière version");
      return { url: asset.browser_download_url, decompress: "xz" };
    } },
  { id: "windows-11", name: "Windows 11", version: "votre ISO Microsoft", kind: "user", sizeGB: 5.4, ram: 4096, diskGB: 64, cpus: 4, bios: "uefi",
    host: "microsoft.com", description: "Microsoft ne permet pas le téléchargement automatique",
    website: "https://www.microsoft.com/software-download/windows11" },
];
app.get("/api/vms/os-catalog", auth, (req,res)=>{
  res.json(OS_CATALOG.map(({ resolve, ...o }) => o));
});

// Fichiers ISO / images disque déjà présents sur le NAS (dossiers ISO et
// Images de chaque volume, dossier libvirt) — proposés en tête de l'assistant.
app.get("/api/vms/local-images", auth, async (req,res)=>{
  try {
    const vols = await getVolumesList();
    const dirs = [];
    for (const v of vols) for (const sub of ["ISO", "Images"]) dirs.push({ dir: path.join(v.path, sub), label: `${v.label.replace(" (système)", "")} › ${sub}` });
    dirs.push({ dir: "/var/lib/libvirt/images", label: "Images libvirt" });
    const seen = new Set(), out = [];
    for (const d of dirs) {
      let names = [];
      try { names = fs.readdirSync(d.dir); } catch { continue; }
      for (const n of names) {
        if (!/\.(iso|qcow2|img)$/i.test(n)) continue;
        const full = path.join(d.dir, n);
        if (seen.has(full)) continue;
        seen.add(full);
        try { const st = fs.statSync(full); if (st.isFile()) out.push({ name: n, path: full, size: st.size, where: d.label, kind: /\.iso$/i.test(n) ? "iso" : "disk" }); } catch {}
      }
    }
    res.json(out);
  } catch(e){ res.status(500).json({error:e.message}); }
});

// Téléchargement d'un système du catalogue vers un dossier choisi. Suivi comme
// un transfert (icône de la barre du haut) ; l'assistant lit l'état via
// GET /api/vms/os-download/:id puis crée la VM avec le fichier obtenu.
async function downloadOsImage(t, os) {
  const { url, decompress } = await os.resolve();
  const fileName = decodeURIComponent(new URL(url).pathname.split("/").pop());
  const dest = path.join(t._destDir, fileName);
  const finalPath = decompress === "xz" ? dest.replace(/\.xz$/, "") : dest;
  t.name = fileName;
  t._abort = new AbortController();
  const r = await fetch(url, { signal: t._abort.signal, redirect: "follow", headers: { "User-Agent": "GravityOS" } });
  if (!r.ok) throw new Error(`Téléchargement refusé (HTTP ${r.status})`);
  t.totalBytes = Number(r.headers.get("content-length")) || 0;
  // Déjà téléchargé en entier : on le réutilise
  if (fs.existsSync(finalPath) && (decompress || (t.totalBytes && fs.statSync(finalPath).size === t.totalBytes))) {
    try { await r.body.cancel(); } catch {}
    t.bytesDone = t.totalBytes;
    return finalPath;
  }
  fs.mkdirSync(t._destDir, { recursive: true });
  const part = dest + ".part";
  const out = fs.createWriteStream(part);
  t._streams = { ws: out };
  try {
    const reader = r.body.getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!out.write(value)) await new Promise(res2 => out.once("drain", res2));
      t.bytesDone += value.length;
    }
    await new Promise((res2, rej) => out.end(err => err ? rej(err) : res2()));
  } catch (e) {
    out.destroy();
    try { fs.unlinkSync(part); } catch {}
    if (t._cancelled) throw Object.assign(new Error("Téléchargement annulé"), { cancelled: true });
    throw e;
  }
  fs.renameSync(part, dest);
  if (decompress === "xz") {
    t.fromLabel = "Décompression...";
    await execAsync(`xz -dkf ${sh(dest)}`);
    try { fs.unlinkSync(dest); } catch {}
  }
  return finalPath;
}
app.post("/api/vms/os-download", auth, async (req,res)=>{
  const os = OS_CATALOG.find(o => o.id === req.body?.osId);
  if (!os || !os.resolve) return res.status(404).json({error:"Système introuvable dans le catalogue"});
  const dir = req.body?.dir;
  if (!dir || typeof dir !== "string" || !(await filesPathAllowed(dir))) return res.status(400).json({error:"Dossier de destination non autorisé"});
  const t = newTransfer(os.name, "download", os.host, path.basename(dir) || dir);
  t._destDir = path.resolve(dir);
  t.resultPath = null;
  downloadOsImage(t, os)
    .then(p => { t.resultPath = p; finishTransfer(t, "done"); })
    .catch(e => finishTransfer(t, t._cancelled ? "cancelled" : "error", e.message));
  res.json({ ok: true, transferId: t.id });
});
app.get("/api/vms/os-download/:id", auth, (req,res)=>{
  const t = transfers.get(req.params.id);
  if (!t) return res.status(404).json({error:"Téléchargement introuvable"});
  res.json({ state: t.state, error: t.error, path: t.resultPath || null, name: t.name, totalBytes: t.totalBytes, bytesDone: t.bytesDone, startedAt: t.startedAt });
});

app.post("/api/vms", auth, async (req,res) => {
  if(isLive()) return res.status(400).json({error:"Impossible en Live CD"});
  const{name,vcpus,memMB,diskGB,diskDir,iso,network,bios,usbDevices,importDisk,importInPlace}=req.body;
  if(!name||!vcpus||!memMB) return res.status(400).json({error:"name, vcpus, memMB requis"});
  const safeName = name.replace(/[^a-zA-Z0-9_-]/g,"");
  // Emplacement du disque : /var/lib/libvirt/images par défaut, ou un volume
  // NAS autorisé (mêmes racines que le parcoureur de dossiers du wizard Docker)
  const targetDir = diskDir && diskDir.trim() ? diskDir.trim() : "/var/lib/libvirt/images";
  if (!isPathAllowed(targetDir)) return res.status(400).json({error:"Emplacement de disque non autorisé"});
  try {
    // Disque : soit un nouveau qcow2 vide, soit importé/converti depuis un
    // disque existant (qcow2 réutilisé tel quel, vdi/vmdk/raw convertis via
    // qemu-img — potentiellement long sur un gros disque, donc en job async),
    // soit — si l'utilisateur l'a explicitement demandé ET que le fichier est
    // déjà au format qcow2 — utilisé directement à son emplacement actuel,
    // sans copie ni conversion (aucune raison de dupliquer un fichier déjà au
    // bon format).
    let diskCmd, dp, externalDisk = null;
    if (importDisk) {
      if (!isPathAllowed(importDisk) || !fs.existsSync(importDisk)) return res.status(400).json({error:"Disque à importer introuvable ou hors des volumes autorisés"});
      const ext = path.extname(importDisk).toLowerCase().replace(".","");
      const fmtMap = { qcow2:"qcow2", vdi:"vdi", vmdk:"vmdk", img:"raw", raw:"raw" };
      const srcFmt = fmtMap[ext];
      if (importInPlace && srcFmt === "qcow2") {
        dp = importDisk;
        diskCmd = "true"; // rien à faire, le fichier est déjà prêt à son emplacement
        externalDisk = importDisk;
      } else {
        dp = path.join(targetDir, `${safeName}.qcow2`);
        diskCmd = srcFmt === "qcow2"
          ? `cp ${sh(importDisk)} ${sh(dp)}`
          : `qemu-img convert -p ${srcFmt ? "-f "+srcFmt : ""} -O qcow2 ${sh(importDisk)} ${sh(dp)}`;
      }
    } else {
      dp = path.join(targetDir, `${safeName}.qcow2`);
      diskCmd = `qemu-img create -f qcow2 ${sh(dp)} ${diskGB||20}G`;
    }
    await execAsync(`mkdir -p ${sh(targetDir)}`);
    const memKB = parseInt(memMB)*1024;
    const cdrom = iso ? `<disk type='file' device='cdrom'><driver name='qemu' type='raw'/><source file='${iso}'/><target dev='sdb' bus='sata'/><readonly/></disk>` : "";
    const bootDev = iso ? "<boot dev='cdrom'/><boot dev='hd'/>" : "<boot dev='hd'/>";
    // Détecter si KVM est disponible (pas dans VirtualBox)
    let domainType = 'kvm';
    try { await execAsync('test -e /dev/kvm'); } catch { domainType = 'qemu'; }
    // Détecter l'émulateur disponible
    let emulator = '/usr/bin/qemu-system-x86_64';
    try { const {stdout:em} = await execAsync('which qemu-system-x86_64 2>/dev/null || echo /usr/bin/qemu-system-x86_64'); emulator = em.trim(); } catch {}

    // Démarrage BIOS (Legacy/SeaBIOS, chipset i440fx) ou UEFI (OVMF, chipset q35)
    const useUefi = bios === "uefi";
    let osBlock;
    if (useUefi) {
      const nvramDir = "/var/lib/libvirt/qemu/nvram";
      await execAsync(`mkdir -p ${nvramDir}`).catch(()=>{});
      const nvramPath = `${nvramDir}/${safeName}_VARS.fd`;
      await execAsync(`test -f "${nvramPath}" || cp /usr/share/OVMF/OVMF_VARS.fd "${nvramPath}"`);
      osBlock = `<type arch='x86_64' machine='q35'>hvm</type><loader readonly='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE.fd</loader><nvram>${nvramPath}</nvram>${bootDev}`;
    } else {
      osBlock = `<type arch='x86_64' machine='pc'>hvm</type>${bootDev}`;
    }

    // Passthrough USB — usbDevices: ["vendorId:productId", ...] (depuis /api/usb)
    const usbBlock = (Array.isArray(usbDevices) ? usbDevices : []).filter(d=>/^[0-9a-fA-F]{4}:[0-9a-fA-F]{4}$/.test(d)).map(d=>{
      const [vendor,product] = d.split(":");
      return `<hostdev mode='subsystem' type='usb'><source><vendor id='0x${vendor}'/><product id='0x${product}'/></source></hostdev>`;
    }).join("");

    // Le chipset q35 (requis par UEFI/OVMF) n'a pas de contrôleur IDE — bus='ide'
    // échoue à la définition ("IDE controllers are unsupported for this QEMU
    // binary or machine type"), bug découvert via un vrai échec de création
    // UEFI signalé par l'utilisateur. i440fx (legacy) supporte IDE nativement,
    // mais autant utiliser SATA dans les deux cas pour rester cohérent avec le
    // lecteur CD-ROM (déjà en bus='sata', dev='sdb' plus bas) et n'avoir qu'un
    // seul chemin de code plutôt qu'un bus conditionnel en plus du chipset.
    const diskTarget = "<target dev='sda' bus='sata'/>";
    const interfaceXml = await buildInterfaceXml(network);
    const xml = `<domain type='${domainType}'><name>${safeName}</name><memory unit='KiB'>${memKB}</memory><currentMemory unit='KiB'>${memKB}</currentMemory><vcpu>${vcpus}</vcpu><os>${osBlock}</os><features><acpi/><apic/></features><clock offset='utc'/><on_poweroff>destroy</on_poweroff><on_reboot>restart</on_reboot><on_crash>destroy</on_crash><devices><emulator>${emulator}</emulator><disk type='file' device='disk'><driver name='qemu' type='qcow2'/><source file='${dp}'/>${diskTarget}</disk>${cdrom}${interfaceXml}<graphics type='vnc' port='-1' listen='0.0.0.0'/><video><model type='vga' vram='16384'/></video><console type='pty'><target type='serial'/></console>${usbBlock}</devices></domain>`;
    const xmlPath = `/tmp/${safeName}-${Date.now()}.xml`;
    fs.writeFileSync(xmlPath, xml);
    // Le disque (création ou import/conversion) tourne en job asynchrone —
    // une conversion vdi/vmdk→qcow2 peut prendre plusieurs minutes sur un
    // gros disque, pas question de bloquer la requête HTTP dessus
    const jobId = runJob(
      `${diskCmd} 2>&1 && echo "Disque prêt : ${dp}" && virsh --connect qemu:///system define ${sh(xmlPath)} 2>&1 && rm -f ${sh(xmlPath)} && echo "VM '${safeName}' définie — démarrez-la depuis la liste"`,
      (success) => { if (success && externalDisk) setExternalDisk(safeName, externalDisk); },
    );
    res.json({ok:true, jobId, disk:dp});
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/vms/:n/start",      auth, async (req,res)=>{try{await virsh(`start ${sh(req.params.n)}`);res.json({ok:true});}catch(e){res.status(500).json({error:e.message});}});
app.post("/api/vms/:n/stop",       auth, async (req,res)=>{try{await virsh(`shutdown ${sh(req.params.n)}`);res.json({ok:true});}catch(e){res.status(500).json({error:e.message});}});
app.post("/api/vms/:n/force-stop", auth, async (req,res)=>{try{await virsh(`destroy ${sh(req.params.n)}`);res.json({ok:true});}catch(e){res.status(500).json({error:e.message});}});
app.post("/api/vms/:n/restart",    auth, async (req,res)=>{try{await virsh(`reboot ${sh(req.params.n)}`);res.json({ok:true});}catch(e){res.status(500).json({error:e.message});}});
// Démarrage automatique de la VM avec le NAS (autostart libvirt)
app.post("/api/vms/:n/autostart", auth, async (req,res)=>{try{await virsh(`autostart ${req.body.enabled?"":"--disable "}${sh(req.params.n)}`);res.json({ok:true});}catch(e){res.status(500).json({error:e.message});}});
app.post("/api/vms/:n/suspend",    auth, async (req,res)=>{try{await virsh(`suspend ${sh(req.params.n)}`);res.json({ok:true});}catch(e){res.status(500).json({error:e.message});}});
app.post("/api/vms/:n/resume",     auth, async (req,res)=>{try{await virsh(`resume ${sh(req.params.n)}`);res.json({ok:true});}catch(e){res.status(500).json({error:e.message});}});
app.delete("/api/vms/:n", auth, async (req,res)=>{
  const name = req.params.n;
  // Choix explicite (case dans la boîte de confirmation, demande de
  // l'utilisateur) plutôt qu'une suppression systématique du disque —
  // cochée par défaut sauf pour un disque importé "en place" (voir
  // POST /api/vms, importInPlace), où on ne veut surtout pas effacer le
  // fichier original de l'utilisateur par défaut.
  const deleteDisk = req.query.deleteDisk !== "false";
  try {
    await virsh(`destroy ${sh(name)}`).catch(()=>{});
    // "--remove-all-storage" ne fait RIEN sur les disques de GravityOS : ils
    // sont écrits directement par qemu-img (voir POST /api/vms), jamais
    // enregistrés dans un pool de stockage libvirt, et libvirt refuse de
    // gérer un stockage qu'il ne "possède" pas ("Storage volume ... is not
    // managed by libvirt") — silencieusement ignoré, le fichier .qcow2 reste
    // sur le disque à chaque suppression de VM depuis le début du projet.
    // Bug découvert en supprimant réellement des VM de test (fichiers
    // orphelins accumulés dans /var/lib/libvirt/images/). Fix : on relève
    // nous-mêmes le(s) chemin(s) du disque principal depuis le XML (device=
    // 'disk' uniquement, jamais un cdrom — une ISO n'appartient pas à la VM)
    // et on les supprime à la main après le undefine.
    // "--nvram" est en plus requis pour une VM UEFI (sinon : "Impossible de
    // redéfinir le domaine avec nvram"), bug également découvert en testant
    // la suppression d'une vraie VM UEFI créée par l'assistant.
    const xml = await virsh(`dumpxml ${sh(name)}`).catch(()=>"");
    const diskPaths = [...xml.matchAll(/<disk type='file' device='disk'>[\s\S]*?<source file='([^']*)'/g)].map(m=>m[1]);
    await virsh(`undefine ${sh(name)} --nvram`);
    if (deleteDisk) {
      for (const p of diskPaths) { if (isPathAllowed(p)) fs.rmSync(p, {force:true}); }
    }
    clearExternalDisk(name);
    // Le raccourci du menu Applications/bureau créé pour cette VM (voir
    // maybeCreateShortcut côté frontend) ne disparaissait jamais avec elle —
    // signalé par un utilisateur réel (icône orpheline restée affichée).
    const shortcuts = loadAppShortcuts();
    const remaining = shortcuts.filter(s => s.vmName !== name);
    if (remaining.length !== shortcuts.length) saveAppShortcuts(remaining);
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// Édition d'une VM déjà définie — jusqu'ici seule la création et les
// actions start/stop/etc existaient, aucun moyen de modifier une VM après
// coup. vCPU/mémoire/réseau exigent la VM arrêtée (--config seul, jamais
// --live : simple et prévisible, s'applique au prochain démarrage plutôt
// que de risquer un hot-plug qui échoue silencieusement selon le pilote
// invité) ; ISO et USB restent modifiables même VM allumée (--config
// --live à la fois : persiste ET prend effet immédiatement), demande
// explicite de l'utilisateur ("si elle est en cours l'édition est possible
// que sur les USB et iso de démarrage").
async function vmIsRunning(name) {
  return (await virsh(`domstate ${sh(name)}`)).trim() === "running";
}
app.put("/api/vms/:n", auth, async (req,res) => {
  if (isLive()) return res.status(400).json({error:"Impossible en Live CD"});
  const name = req.params.n;
  if (!/^[a-zA-Z0-9_-]+$/.test(name)) return res.status(400).json({error:"Nom de VM invalide"});
  const { vcpus, memMB, network, iso, usbDevices } = req.body;
  try {
    const running = await vmIsRunning(name);
    if (running && (vcpus || memMB || network)) {
      return res.status(400).json({error:"Arrêtez la VM pour modifier vCPU/mémoire/réseau — seuls l'ISO et l'USB restent modifiables pendant l'exécution"});
    }
    if (vcpus) {
      const n = parseInt(vcpus, 10);
      if (!n || n < 1 || n > 32) return res.status(400).json({error:"vCPU invalide (1-32)"});
      await virsh(`setvcpus ${sh(name)} ${n} --config --maximum`);
      await virsh(`setvcpus ${sh(name)} ${n} --config`);
    }
    if (memMB) {
      const kb = parseInt(memMB, 10) * 1024;
      if (!kb || kb < 256*1024) return res.status(400).json({error:"Mémoire invalide (minimum 256 Mo)"});
      await virsh(`setmaxmem ${sh(name)} ${kb} --config`);
      await virsh(`setmem ${sh(name)} ${kb} --config`);
    }
    if (network) {
      if (!/^[a-zA-Z0-9_-]+$/.test(network)) return res.status(400).json({error:"Nom de réseau invalide"});
      const xml = await virsh(`dumpxml ${sh(name)}`);
      // Remplace tout le bloc <interface>...</interface> (pas juste
      // l'attribut "network" comme avant) : passer du réseau NAT libvirt au
      // pont direct (macvtap) ou inversement change le type d'interface
      // lui-même, pas seulement sa source. Le MAC existant est préservé
      // (réinjecté dans le nouveau bloc) pour ne pas changer d'adresse
      // matérielle à chaque édition — évite une nouvelle demande DHCP.
      const ifaceMatch = xml.match(/<interface type='(?:network|direct)'>[\s\S]*?<\/interface>/);
      if (!ifaceMatch) {
        return res.status(400).json({error:"Interface réseau non reconnue dans le XML de cette VM — modification manuelle requise"});
      }
      const mac = (ifaceMatch[0].match(/<mac address='([^']*)'\/>/)||[])[1];
      let interfaceXml = await buildInterfaceXml(network);
      if (mac) interfaceXml = interfaceXml.replace(/^(<interface[^>]*>)/, `$1<mac address='${mac}'/>`);
      const updated = xml.replace(ifaceMatch[0], interfaceXml);
      const xmlPath = `/tmp/${name}-edit-${Date.now()}.xml`;
      fs.writeFileSync(xmlPath, updated);
      await virsh(`define ${sh(xmlPath)}`);
      fs.rmSync(xmlPath, {force:true});
    }
    // ISO de démarrage — target 'sdb' fixe (bus sata), convention utilisée
    // partout ailleurs dans le fichier (POST /api/vms). "change-media"
    // exige qu'un lecteur CD-ROM existe déjà dans le XML (créé avec une ISO
    // au départ) ; sinon on en attache un nouveau. iso==="" éjecte sans
    // rien attacher (VM créée sans ISO au départ, rien à éjecter).
    if (iso !== undefined) {
      if (iso && !isPathAllowed(iso)) return res.status(400).json({error:"ISO hors des volumes autorisés"});
      const liveFlags = running ? "--live --config" : "--config";
      const xml = await virsh(`dumpxml ${sh(name)}`);
      const hasCdrom = /<disk type='file' device='cdrom'>/.test(xml);
      if (iso) {
        if (hasCdrom) await virsh(`change-media ${sh(name)} sdb --update ${sh(iso)} ${liveFlags}`);
        else await virsh(`attach-disk ${sh(name)} ${sh(iso)} sdb --type cdrom --mode readonly ${liveFlags}`);
      } else if (hasCdrom) {
        await virsh(`change-media ${sh(name)} sdb --eject ${liveFlags}`).catch(()=>{});
      }
    }
    // USB passthrough — comparaison de la liste souhaitée avec les hostdev
    // USB actuellement présents dans le XML (format vendorId:productId,
    // même identifiant que /api/usb et POST /api/vms), attache/détache un
    // par un les différences plutôt que de tout redéfinir d'un coup (plus
    // sûr en live : un detach-device sur un device absent échoue proprement
    // sans toucher au reste).
    if (Array.isArray(usbDevices)) {
      const liveFlags = running ? "--live --config" : "--config";
      const xml = await virsh(`dumpxml ${sh(name)}`);
      const current = [...xml.matchAll(/<hostdev mode='subsystem' type='usb'[^>]*>[\s\S]*?<vendor id='0x([0-9a-fA-F]{4})'\/>[\s\S]*?<product id='0x([0-9a-fA-F]{4})'\/>[\s\S]*?<\/hostdev>/g)]
        .map(m => `${m[1]}:${m[2]}`);
      const desired = usbDevices.filter(d => /^[0-9a-fA-F]{4}:[0-9a-fA-F]{4}$/.test(d));
      const toAdd = desired.filter(d => !current.includes(d));
      const toRemove = current.filter(d => !desired.includes(d));
      for (const d of [...toAdd, ...toRemove]) {
        const [vendor, product] = d.split(":");
        const devXml = `<hostdev mode='subsystem' type='usb'><source><vendor id='0x${vendor}'/><product id='0x${product}'/></source></hostdev>`;
        const devPath = `/tmp/${name}-usb-${vendor}${product}-${Date.now()}.xml`;
        fs.writeFileSync(devPath, devXml);
        const action = toAdd.includes(d) ? "attach-device" : "detach-device";
        await virsh(`${action} ${sh(name)} ${sh(devPath)} ${liveFlags}`).catch(()=>{});
        fs.rmSync(devPath, {force:true});
      }
    }
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// IP actuelle d'une VM — utilisé par les raccourcis "dynamiques" (voir
// /api/app-shortcuts) pour résoudre l'adresse au moment du clic plutôt que
// de la figer à la création : une VM a une IP attribuée par DHCP, qui peut
// changer d'un démarrage à l'autre, contrairement à l'IP du NAS lui-même.
app.get("/api/vms/:n/ip", auth, async (req,res) => {
  try { res.json({ ip: await vmIp(req.params.n) }); }
  catch(e){ res.status(500).json({error:e.message}); }
});

// ── Console VM temps réel (noVNC dans le navigateur) ─────────────────────────
// Chaque VM utilise déjà <graphics type='vnc' port='-1'/> (port assigné par
// libvirt, écoute en 127.0.0.1) ; la WebUI fait elle-même le pont TCP brut ↔
// WebSocket (/vnc/<vm>, session obligatoire) pour que le canvas noVNC (servi
// en statique depuis le paquet Debian, pas de CDN) puisse s'y connecter.
// Port VNC local (127.0.0.1 seulement, géré par libvirt) d'une VM démarrée.
async function vncPortFor(name) {
  const state = (await virsh(`domstate ${sh(name)}`)).trim();
  if (state !== "running") throw new Error("La VM doit être démarrée pour ouvrir la console");
  const display = (await virsh(`vncdisplay ${sh(name)}`)).trim(); // ex: "127.0.0.1:0" ou ":0"
  const dispNum = parseInt(display.split(":").pop(), 10);
  if (isNaN(dispNum)) throw new Error("Port VNC introuvable pour cette VM");
  return 5900 + dispNum;
}
// Vérifie que la console est disponible ; la connexion elle-même passe par
// le WebSocket authentifié /vnc/<vm> (voir le routage "upgrade" en haut).
app.get("/api/vms/:n/console", auth, async (req,res) => {
  try { await vncPortFor(req.params.n); res.json({ok:true}); }
  catch(e){ res.status(400).json({error:e.message}); }
});
// Les ISOs vivent désormais dans le dossier personnel (~/ISO), pas
// /var/lib/libvirt/images — cohérent avec l'app Fichiers et son raccourci ISO
app.get("/api/isos", auth, (req,res)=>{try{const d=isoDir();fs.mkdirSync(d,{recursive:true});res.json(fs.readdirSync(d).filter(f=>f.endsWith(".iso")).map(f=>({name:f,path:path.join(d,f),size:fs.statSync(path.join(d,f)).size})));}catch{res.json([]);}});
// Envoi direct depuis l'ordinateur de l'utilisateur — une ISO atterrit dans
// ~/ISO (visible dans la liste ISOs et l'app Fichiers), tout autre disque
// (qcow2/vdi/vmdk) atterrit dans /var/lib/libvirt/images comme avant, pour
// le sélecteur "importer un disque" de la création de VM
if (multer) {
  fs.mkdirSync("/var/lib/libvirt/images", {recursive:true});
  const upload = multer({
    storage: multer.diskStorage({
      destination: (req,file,cb)=>{
        const dir = file.originalname.toLowerCase().endsWith(".iso") ? isoDir() : "/var/lib/libvirt/images";
        fs.mkdirSync(dir, {recursive:true});
        cb(null, dir);
      },
      filename: (req,file,cb)=>cb(null, file.originalname.replace(/[^a-zA-Z0-9._-]/g,"_"))
    }),
    limits: { fileSize: 20 * 1024 * 1024 * 1024 } // 20 Go max (ISO/disques peuvent être volumineux)
  });
  app.post("/api/vms/upload", auth, upload.single("file"), (req,res)=>{
    if (!req.file) return res.status(400).json({error:"Aucun fichier reçu"});
    res.json({ok:true, name:req.file.filename, path:req.file.path, size:req.file.size});
  });
} else {
  app.post("/api/vms/upload", auth, (req,res)=> res.status(500).json({error:"Module d'upload indisponible — relancez 'Mettre à jour' pour l'installer"}) );
}
app.post("/api/isos/download", auth, (req,res)=>{
  const { url, name } = req.body;
  if (!url || !/^https?:\/\//.test(url)) return res.status(400).json({error:"URL invalide (http/https requis)"});
  const fname = (name || path.basename(new URL(url).pathname) || `image-${Date.now()}.iso`).replace(/[^a-zA-Z0-9._-]/g,"_");
  const dest = `/var/lib/libvirt/images/${fname}`;
  const jobId = runJob(`mkdir -p /var/lib/libvirt/images && wget --progress=dot:giga ${sh(url)} -O ${sh(dest)} 2>&1`);
  res.json({ok:true, jobId, dest});
});
app.delete("/api/isos/:name", auth, (req,res)=>{
  try {
    const f = path.join("/var/lib/libvirt/images", req.params.name.replace(/[^a-zA-Z0-9._-]/g,""));
    if (!f.endsWith(".iso") || !fs.existsSync(f)) return res.status(404).json({error:"ISO introuvable"});
    fs.unlinkSync(f);
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.get("/api/usb",            auth, async(req,res)=>{try{const{stdout}=await execAsync("lsusb");res.json(stdout.split("\n").filter(Boolean).map(l=>{const m=l.match(/Bus (\d+) Device (\d+): ID (\S+) (.+)/);return m?{bus:m[1],device:m[2],id:m[3],name:m[4]}:null;}).filter(Boolean));}catch{res.json([]);}});
app.get("/api/networks",       auth, async(req,res)=>{try{const r=await virsh("net-list --all");res.json(r.split("\n").slice(2).filter(Boolean).map(l=>{const p=l.trim().split(/\s{2,}/);return{name:p[0],state:p[1]};}).filter(n=>n.name));}catch{res.json([]);}});

// ── Jobs asynchrones génériques (pull d'image, compose, volumes, RAID, backup)
//    même principe que streamUpdate mais plusieurs jobs concurrents, par id ────
const jobs = new Map();
// Une entrée par job jamais nettoyée = fuite mémoire réelle découverte sur
// cette session : les 23 points d'appel de runJob() (VMs, Docker, Magasin,
// sauvegardes, tâches planifiées...) accumulaient chacun leur log complet en
// mémoire pour toute la durée de vie du service, sans jamais être libérés —
// plausiblement la cause d'un NAS qui sature en RAM même "sans rien
// installé" après des semaines d'utilisation normale (chaque pull d'image,
// chaque sauvegarde, chaque vérification planifiée laissant une trace
// permanente). Purge différée (le temps que l'UI lise l'état final) +
// plafond dur en garde-fou si un usage inhabituel accélère le rythme.
const JOB_TTL_MS = 15 * 60 * 1000;
const JOB_MAX_COUNT = 300;
function runJob(cmd, onDone) {
  if (jobs.size >= JOB_MAX_COUNT) jobs.delete(jobs.keys().next().value);
  const jobId = crypto.randomBytes(8).toString("hex");
  // Toujours une première ligne immédiate : sans ça la boîte de log reste
  // vide tant que la commande n'a rien écrit (ex: pull d'une grosse image
  // qui met du temps avant le premier octet), donnant l'impression que rien
  // ne se passe.
  const job = { log: ["$ "+cmd.trim().split("\n")[0]+"\n"], running: true };
  jobs.set(jobId, job);
  const child = spawn("bash", ["-c", cmd], { env:{...process.env, DEBIAN_FRONTEND:"noninteractive", LANG:"C"} });
  child.stdout.on("data", d=>job.log.push(d.toString()));
  child.stderr.on("data", d=>job.log.push(d.toString()));
  child.on("close", code=>{
    job.running=false;
    job.log.push(`\n=== ${code===0?"Terminé ✓":"Erreur (code "+code+")"} ===`);
    // onDone optionnel : permet à un appelant (ex. tâche de sauvegarde planifiée)
    // de réagir à la fin du job sans avoir à repoller /api/jobs/:id
    onDone?.(code===0, job.log.join(""));
    setTimeout(() => jobs.delete(jobId), JOB_TTL_MS).unref();
  });
  return jobId;
}
app.get("/api/jobs/:id", auth, (req,res)=>{
  const job = jobs.get(req.params.id);
  if(!job) return res.status(404).json({error:"Job introuvable"});
  res.json({log: job.log.join(""), running: job.running, success: job.success});
});
function sh(v){ return `'${String(v).replace(/'/g,"'\\''")}'`; }

// ══════════════════════════════════════════════════════════════════════════════
//  RÉSEAU (HÔTE) — Paramètres > Réseau (Général + Interface réseau), distinct
//  des réseaux virtuels libvirt (/api/networks) et Docker ci-dessus. Repose sur
//  nmcli (NetworkManager, présent dans la liste de paquets de l'ISO GravityOS)
//  quand disponible ; renvoie explicitement une erreur "indisponible" sinon
//  plutôt que d'inventer un résultat (même principe que getSmartStatus).
// ══════════════════════════════════════════════════════════════════════════════
let nmcliAvailable = null;
async function hasNmcli() {
  if (nmcliAvailable === null) {
    nmcliAvailable = await execAsync("command -v nmcli").then(()=>true).catch(()=>false);
  }
  return nmcliAvailable;
}
const VIRTUAL_IFACE_RE = /^(lo|docker\d*|veth|br-|virbr|tap|vnet|tun|wg|ppp)/;

async function listPhysicalIfaces() {
  const { stdout } = await execAsync("ip -j addr show 2>/dev/null").catch(()=>({stdout:"[]"}));
  let links = [];
  try { links = JSON.parse(stdout); } catch {}
  return links.filter(l => (l.link_type === "ether" || /^bond/.test(l.ifname)) && !VIRTUAL_IFACE_RE.test(l.ifname));
}
async function nmcliConnFor(ifname) {
  const { stdout } = await execAsync("nmcli -t -f DEVICE,CONNECTION device status 2>/dev/null").catch(()=>({stdout:""}));
  for (const line of stdout.split("\n")) {
    const [dev, ...rest] = line.split(":");
    const conn = rest.join(":");
    if (dev === ifname && conn && conn !== "--") return conn;
  }
  return null;
}
function prefixToMask(prefix) {
  const n = parseInt(prefix, 10) || 24;
  const bits = "1".repeat(n) + "0".repeat(32 - n);
  return bits.match(/.{8}/g).map(b => parseInt(b, 2)).join(".");
}
function maskToPrefix(mask) {
  return (mask || "255.255.255.0").split(".").reduce((acc, o) => acc + ((parseInt(o, 10) >>> 0).toString(2).match(/1/g) || []).length, 0);
}
async function nmField(conn, f) {
  const { stdout } = await execAsync(`nmcli -t -f ${f} con show ${sh(conn)} 2>/dev/null`).catch(()=>({stdout:""}));
  const idx = stdout.indexOf(":");
  return idx === -1 ? "" : stdout.slice(idx + 1).trim();
}

app.get("/api/network/general", auth, async(req,res)=>{
  try {
    const hostname = (await execAsync("hostname").catch(()=>({stdout:""}))).stdout.trim();
    const gw4 = (await execAsync("ip route show default 2>/dev/null").catch(()=>({stdout:""}))).stdout;
    const gw6 = (await execAsync("ip -6 route show default 2>/dev/null").catch(()=>({stdout:""}))).stdout;
    const gwMatch = gw4.match(/default via ([\d.]+)/);
    const gw6Match = gw6.match(/default via ([0-9a-fA-F:]+)/);
    const resolv = fs.existsSync("/etc/resolv.conf") ? fs.readFileSync("/etc/resolv.conf", "utf8") : "";
    const nameservers = [...resolv.matchAll(/^nameserver\s+(\S+)/gm)].map(m => m[1]);
    const nm = await hasNmcli();
    let dnsManual = false;
    if (nm) {
      const active = (await execAsync("nmcli -t -f NAME con show --active 2>/dev/null").catch(()=>({stdout:""}))).stdout.split("\n").filter(Boolean)[0];
      if (active) dnsManual = (await nmField(active, "ipv4.ignore-auto-dns")) === "yes";
    }
    res.json({
      hostname,
      gateway: gwMatch ? gwMatch[1] : null,
      gatewayV6: gw6Match ? gw6Match[1] : null,
      dnsManual,
      dnsPreferred: nameservers[0] || "",
      dnsAlternate: nameservers[1] || "",
      nmcliAvailable: nm,
    });
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.post("/api/network/general", auth, async(req,res)=>{
  const { hostname, dnsManual, dnsPreferred, dnsAlternate } = req.body;
  try {
    if (hostname) await execAsync(`hostnamectl set-hostname ${sh(hostname.replace(/[^a-zA-Z0-9-]/g,""))}`).catch(()=>{});
    if (dnsManual !== undefined) {
      if (!(await hasNmcli())) {
        return res.status(503).json({ error: "Configuration DNS manuelle indisponible : NetworkManager (nmcli) n'est pas actif sur cette machine." });
      }
      const active = (await execAsync("nmcli -t -f NAME con show --active 2>/dev/null").catch(()=>({stdout:""}))).stdout.split("\n").filter(Boolean)[0];
      if (!active) throw new Error("Aucune connexion réseau active trouvée");
      if (dnsManual) {
        const dns = [dnsPreferred, dnsAlternate].filter(Boolean).join(" ");
        await execAsync(`nmcli con mod ${sh(active)} ipv4.ignore-auto-dns yes ipv4.dns ${sh(dns)}`);
      } else {
        await execAsync(`nmcli con mod ${sh(active)} ipv4.ignore-auto-dns no ipv4.dns ""`);
      }
      await execAsync(`nmcli con up ${sh(active)}`).catch(()=>{});
    }
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.get("/api/network/proxy", auth, async(req,res)=>{
  try {
    const env = fs.existsSync("/etc/environment") ? fs.readFileSync("/etc/environment", "utf8") : "";
    const m = env.match(/^https?_proxy=["']?http:\/\/([^:"'\s]+):(\d+)["']?/mi);
    res.json({ enabled: !!m, address: m ? m[1] : "", port: m ? m[2] : "" });
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/network/proxy", auth, async(req,res)=>{
  const { enabled, address, port } = req.body;
  try {
    let env = fs.existsSync("/etc/environment") ? fs.readFileSync("/etc/environment", "utf8") : "";
    env = env.split("\n").filter(l => !/^(https?|ftp)_proxy=/i.test(l)).join("\n").trim();
    if (enabled && address && port) {
      const url = `http://${address}:${port}`;
      env += (env ? "\n" : "") + `http_proxy="${url}"\nhttps_proxy="${url}"\n`;
    }
    fs.writeFileSync("/etc/environment", env.trim() + "\n");
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

function ifaceKind(ifname) {
  if (/^bond/.test(ifname)) return "bond";
  // Détection fiable indépendante du nom : /sys/class/net/<if>/wireless
  // n'existe que pour les interfaces Wi-Fi (piloté par le driver, pas une
  // convention de nommage) — repli sur le préfixe udev "wl*" si absent.
  try { if (fs.existsSync(`/sys/class/net/${ifname}/wireless`)) return "wifi"; } catch {}
  if (/^wl/.test(ifname)) return "wifi";
  return "ethernet";
}
app.get("/api/network/interfaces", auth, async(req,res)=>{
  try {
    const ifaces = await listPhysicalIfaces();
    const nm = await hasNmcli();
    const out = await Promise.all(ifaces.map(async l => {
      const addr4 = (l.addr_info || []).find(a => a.family === "inet");
      const connection = nm ? await nmcliConnFor(l.ifname).catch(()=>null) : null;
      return {
        name: l.ifname,
        mac: l.address || "",
        connected: l.operstate === "UP",
        mtu: l.mtu,
        ipv4: addr4 ? `${addr4.local}/${addr4.prefixlen}` : null,
        connection,
        type: ifaceKind(l.ifname),
      };
    }));
    res.json(out);
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.get("/api/network/interfaces/:name/config", auth, async(req,res)=>{
  const name = req.params.name.replace(/[^a-zA-Z0-9.:_-]/g,"");
  try {
    const nm = await hasNmcli();
    if (!nm) {
      const { stdout } = await execAsync(`ip -j addr show ${sh(name)} 2>/dev/null`).catch(()=>({stdout:"[]"}));
      let l = null; try { l = JSON.parse(stdout)[0] || null; } catch {}
      const addr4 = l && (l.addr_info || []).find(a => a.family === "inet");
      return res.json({
        available: false,
        ipv4: { method: addr4 ? "static" : "dhcp", address: addr4?.local || "", netmask: addr4 ? prefixToMask(addr4.prefixlen) : "255.255.255.0", gateway: "", dns: "" },
        mtuManual: false, mtu: l?.mtu || 1500,
        vlanEnabled: false, vlanId: "", setDefault: true,
      });
    }
    const conn = await nmcliConnFor(name);
    if (!conn) return res.json({ available: true, noConnection: true });
    const method = await nmField(conn, "ipv4.method");
    const addresses = await nmField(conn, "ipv4.addresses");
    const gateway = await nmField(conn, "ipv4.gateway");
    const dns = await nmField(conn, "ipv4.dns");
    const mtu = await nmField(conn, "802-3-ethernet.mtu");
    const neverDefault = await nmField(conn, "ipv4.never-default");
    const [address, prefix] = (addresses || "").split("/");
    res.json({
      available: true,
      connection: conn,
      ipv4: {
        method: method === "auto" ? "dhcp" : "static",
        address: address || "",
        netmask: prefix ? prefixToMask(prefix) : "255.255.255.0",
        gateway: gateway || "",
        dns: dns || "",
      },
      mtuManual: !!(mtu && mtu !== "" && mtu !== "0" && mtu !== "auto"),
      mtu: mtu && mtu !== "" && mtu !== "0" && mtu !== "auto" ? parseInt(mtu, 10) : 1500,
      vlanEnabled: false, vlanId: "",
      setDefault: neverDefault !== "yes",
    });
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.post("/api/network/interfaces/:name/config", auth, async(req,res)=>{
  const name = req.params.name.replace(/[^a-zA-Z0-9.:_-]/g,"");
  if (!(await hasNmcli())) {
    return res.status(503).json({ error: "Configuration indisponible : NetworkManager (nmcli) n'est pas actif sur cette machine." });
  }
  try {
    const conn = (await nmcliConnFor(name)) || name;
    const { method, address, netmask, gateway, dns } = req.body.ipv4 || {};
    const mtuManual = !!req.body.mtuManual;
    const mtu = req.body.mtu;
    if (method === "dhcp") {
      await execAsync(`nmcli con mod ${sh(conn)} ipv4.method auto`);
    } else {
      const prefix = maskToPrefix(netmask);
      await execAsync(`nmcli con mod ${sh(conn)} ipv4.method manual ipv4.addresses ${sh(`${address}/${prefix}`)} ipv4.gateway ${sh(gateway || "")} ipv4.dns ${sh(dns || "")}`);
    }
    await execAsync(`nmcli con mod ${sh(conn)} 802-3-ethernet.mtu ${mtuManual && mtu ? sh(String(mtu)) : "auto"}`).catch(()=>{});
    await execAsync(`nmcli con mod ${sh(conn)} ipv4.never-default ${req.body.setDefault ? "no" : "yes"}`).catch(()=>{});
    if (req.body.vlanEnabled && req.body.vlanId) {
      const vlanId = String(req.body.vlanId).replace(/[^0-9]/g,"");
      const vlanConn = `${name}.${vlanId}`;
      const exists = (await execAsync("nmcli -t -f NAME con show 2>/dev/null").catch(()=>({stdout:""}))).stdout.split("\n").includes(vlanConn);
      if (!exists) await execAsync(`nmcli con add type vlan con-name ${sh(vlanConn)} dev ${sh(name)} id ${sh(vlanId)}`);
      await execAsync(`nmcli con up ${sh(vlanConn)}`).catch(()=>{});
    }
    await execAsync(`nmcli con up ${sh(conn)}`);
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.post("/api/network/bonds", auth, async(req,res)=>{
  if (!(await hasNmcli())) {
    return res.status(503).json({ error: "Indisponible : NetworkManager (nmcli) n'est pas actif sur cette machine." });
  }
  const { name, mode, slaves } = req.body;
  const safeName = (name || "").replace(/[^a-zA-Z0-9_-]/g,"");
  if (!safeName || !Array.isArray(slaves) || slaves.length < 2) {
    return res.status(400).json({ error: "Nom de liaison et au moins 2 interfaces requis" });
  }
  try {
    await execAsync(`nmcli con add type bond ifname ${sh(safeName)} mode ${sh(mode || "active-backup")}`);
    for (const s of slaves) {
      const safeSlave = String(s).replace(/[^a-zA-Z0-9.:_-]/g,"");
      await execAsync(`nmcli con add type ethernet ifname ${sh(safeSlave)} master ${sh(safeName)}`);
    }
    await execAsync(`nmcli con up ${sh(safeName)}`);
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.get("/api/network/vpn-profiles", auth, async(req,res)=>{
  if (!(await hasNmcli())) return res.json([]);
  try {
    const { stdout } = await execAsync("nmcli -t -f NAME,TYPE,DEVICE con show 2>/dev/null").catch(()=>({stdout:""}));
    res.json(stdout.split("\n").filter(Boolean).map(l => {
      const [name, type, device] = l.split(":");
      return { name, type, active: !!device };
    }).filter(p => p.type === "vpn"));
  } catch { res.json([]); }
});
if (multer) {
  const vpnUpload = multer({ dest: "/tmp/gravity-vpn-upload" });
  app.post("/api/network/vpn-profiles", auth, vpnUpload.single("file"), async(req,res)=>{
    if (!(await hasNmcli())) return res.status(503).json({ error: "Indisponible : NetworkManager (nmcli) n'est pas actif sur cette machine." });
    if (!req.file) return res.status(400).json({ error: "Fichier .ovpn requis" });
    try {
      await execAsync(`nmcli con import type openvpn file ${sh(req.file.path)}`);
      res.json({ok:true});
    } catch(e){ res.status(500).json({error:e.message}); }
    finally { fs.unlink(req.file.path, ()=>{}); }
  });
}
app.post("/api/network/vpn-profiles/:name/toggle", auth, async(req,res)=>{
  try { await execAsync(`nmcli con ${req.body.active ? "up" : "down"} ${sh(req.params.name)}`); res.json({ok:true}); }
  catch(e){ res.status(500).json({error:e.message}); }
});
app.delete("/api/network/vpn-profiles/:name", auth, async(req,res)=>{
  try { await execAsync(`nmcli con delete ${sh(req.params.name)}`); res.json({ok:true}); }
  catch(e){ res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  TERMINAL — Paramètres > Terminal (activation SSH + port)
// ══════════════════════════════════════════════════════════════════════════════
const SSHD_CONFIG = "/etc/ssh/sshd_config";
// La connexion SSH de root par mot de passe est interdite (PermitRootLogin
// prohibit-password : clé seulement). Root partageait le mot de passe de la
// WebUI et sshd n'a pas de blocage après des essais ratés : un port 22 ouvert
// sur Internet = attaque directe en root. On passe par le compte admin + sudo.
// Idempotent : corrige aussi les NAS déjà installés (ISO avec "PermitRootLogin
// yes") et les fichiers de /etc/ssh/sshd_config.d ; config validée par
// "sshd -t" avant rechargement, restaurée si invalide.
async function hardenSshRootLogin() {
  try {
    const files = [SSHD_CONFIG];
    try { for (const f of fs.readdirSync("/etc/ssh/sshd_config.d")) if (f.endsWith(".conf")) files.push(`/etc/ssh/sshd_config.d/${f}`); } catch {}
    const original = new Map();
    for (const f of files) {
      let text; try { text = fs.readFileSync(f, "utf8"); } catch { continue; }
      const fixed = text.replace(/^(\s*)PermitRootLogin\s+yes\b.*$/gim, "$1PermitRootLogin prohibit-password");
      if (fixed !== text) { original.set(f, text); fs.writeFileSync(f, fixed); }
    }
    if (!original.size) return false;
    try {
      await execAsync("mkdir -p -m0755 /run/sshd").catch(() => {});
      await execAsync("sshd -t");
    } catch (e) {
      for (const [f, text] of original) fs.writeFileSync(f, text);
      throw e;
    }
    await execAsync("systemctl is-active ssh").then(() => execAsync("systemctl reload ssh")).catch(() => {});
    console.log("SSH : connexion de root par mot de passe interdite (PermitRootLogin prohibit-password)");
    return true;
  } catch (e) { console.error("Durcissement SSH:", e.message); return false; }
}
// ── Pare-feu : ports publiés par Docker ─────────────────────────────────────
// Docker publie un port par DNAT (table nat) puis FORWARD : le trafic ne passe
// jamais par les règles d'entrée d'ufw (chaîne INPUT). Un conteneur avec
// "-p 5000:5000" est donc joignable depuis Internet même si ufw "refuse tout",
// et un port ouvert sur la box par erreur expose le conteneur.
// Correctif standard : la chaîne DOCKER-USER (évaluée avant les règles de
// Docker). Règles : connexions déjà établies et trafic venant du réseau local
// (RFC 1918, loopback, lien local, CGNAT/Tailscale — donc aussi les conteneurs,
// les VM et nginx) passent ; tout le reste est écarté, sauf ouverture
// explicite par `ufw route allow proto tcp to any port N`
// (chaîne ufw-user-forward). Bloc géré dans /etc/ufw/after.rules.
const UFW_AFTER_RULES = "/etc/ufw/after.rules";
const DOCKER_FW_BEGIN = "# BEGIN GRAVITYOS DOCKER-USER";
const DOCKER_FW_END = "# END GRAVITYOS DOCKER-USER";
function dockerFirewallBlock() {
  return [
    DOCKER_FW_BEGIN,
    "# Géré par GravityOS : ne pas modifier à la main (réécrit au démarrage du service).",
    "# Ouvrir un port de conteneur à Internet : ufw route allow proto tcp to any port <port>",
    "*filter",
    // Seule DOCKER-USER est déclarée : redéclarer ufw-user-forward (déjà créée
    // par before.rules d'ufw) la VIDERAIT et effacerait les `ufw route allow`.
    ":DOCKER-USER - [0:0]",
    "-A DOCKER-USER -m conntrack --ctstate RELATED,ESTABLISHED -j RETURN",
    "-A DOCKER-USER -s 127.0.0.0/8 -j RETURN",
    "-A DOCKER-USER -s 10.0.0.0/8 -j RETURN",
    "-A DOCKER-USER -s 172.16.0.0/12 -j RETURN",
    "-A DOCKER-USER -s 192.168.0.0/16 -j RETURN",
    "-A DOCKER-USER -s 169.254.0.0/16 -j RETURN",
    "-A DOCKER-USER -s 100.64.0.0/10 -j RETURN",
    "-A DOCKER-USER -j ufw-user-forward",
    "-A DOCKER-USER -j DROP",
    "COMMIT",
    DOCKER_FW_END,
  ].join("\n");
}
// Idempotent : (ré)écrit le bloc s'il manque ou a changé, puis recharge ufw ;
// si le rechargement échoue, l'ancien fichier est restauré. Sans ufw (pas de
// fichier) ou avec un bloc "ufw-docker" déjà installé à la main : rien.
async function ensureDockerFirewall() {
  try {
    if (!fs.existsSync(UFW_AFTER_RULES)) return false;
    const text = fs.readFileSync(UFW_AFTER_RULES, "utf8");
    if (text.includes("BEGIN UFW AND DOCKER")) return false;
    const block = dockerFirewallBlock();
    const a = text.indexOf(DOCKER_FW_BEGIN);
    const b = a >= 0 ? text.indexOf(DOCKER_FW_END, a) : -1;
    let next;
    if (a >= 0 && b > a) {
      if (text.slice(a, b + DOCKER_FW_END.length) === block) return false;
      next = text.slice(0, a) + block + text.slice(b + DOCKER_FW_END.length);
    } else {
      next = text.replace(/\n*$/, "\n") + "\n" + block + "\n";
    }
    fs.writeFileSync(UFW_AFTER_RULES, next);
    let out = "";
    try { out = String((await execAsync("ufw reload")).stdout || ""); }
    catch (e) { fs.writeFileSync(UFW_AFTER_RULES, text); throw e; }
    console.log(/not enabled/i.test(out)
      ? "Pare-feu Docker : règles écrites, appliquées dès qu'ufw sera activé (ufw est inactif : aucun pare-feu pour l'instant)"
      : "Pare-feu : ports publiés par Docker limités au réseau local (DOCKER-USER)");
    return true;
  } catch (e) { console.error("Pare-feu Docker:", e.message); return false; }
}

// Fichiers de /etc/gravity qui contiennent des secrets (identifiants de
// sauvegarde distante, identifiants de session) : lisibles par root seulement.
function securePrivateFiles() {
  for (const f of ["sessions.json", "backup-remotes.json", "backup-tasks.json", "token", "mqtt.json"]) {
    try { fs.chmodSync(`${CFG}/${f}`, 0o600); } catch {}
  }
}

app.get("/api/terminal/ssh", auth, async(req,res)=>{
  try {
    const available = await execAsync("command -v sshd").then(()=>true).catch(()=>false);
    if (!available) return res.json({available:false, active:false, port:22});
    const active = (await execAsync("systemctl is-active ssh 2>/dev/null").catch(e=>({stdout:e.stdout||"inactive"}))).stdout.trim()==="active";
    let port = 22;
    try {
      const m = fs.readFileSync(SSHD_CONFIG,"utf8").match(/^\s*Port\s+(\d+)/m);
      if (m) port = parseInt(m[1],10);
    } catch {}
    res.json({available:true, active, port});
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/terminal/ssh", auth, async(req,res)=>{
  const available = await execAsync("command -v sshd").then(()=>true).catch(()=>false);
  if (!available) return res.status(503).json({error:"SSH (openssh-server) n'est pas installé sur cette machine."});
  const safePort = parseInt(req.body.port,10);
  if (!safePort || safePort<1 || safePort>65535) return res.status(400).json({error:"Port invalide (1-65535)"});
  try {
    const oldPorts = sshPorts();
    let conf = fs.readFileSync(SSHD_CONFIG,"utf8");
    conf = /^\s*#?\s*Port\s+\d+/m.test(conf) ? conf.replace(/^\s*#?\s*Port\s+\d+/m, `Port ${safePort}`) : `Port ${safePort}\n${conf}`;
    fs.writeFileSync(SSHD_CONFIG, conf);
    // "sshd -t" échoue avec "Missing privilege separation directory: /run/sshd"
    // si SSH n'a encore jamais été démarré via systemd depuis le dernier
    // redémarrage — /run est un tmpfs recréé vide à chaque boot, et ce
    // répertoire n'est normalement créé que par l'ExecStartPre du service
    // ssh.service (signalé par un utilisateur réel qui activait SSH pour la
    // première fois après un boot).
    await execAsync("mkdir -p -m0755 /run/sshd").catch(()=>{});
    await execAsync("sshd -t"); // valide la config avant de l'appliquer
    // Réseau local seulement (même pare-feu inactif : règles écrites pour son activation) ;
    // l'ancien port est fermé au lieu de rester ouvert à tous.
    for (const old of oldPorts) if (Number(old) !== safePort) await removeUfwPortRules(old, "tcp");
    await restrictPortsToLan([{ port: String(safePort), proto: "tcp" }], "SSH", { always: true });
    if (req.body.active) {
      await execAsync("systemctl enable ssh 2>/dev/null").catch(()=>{});
      await execAsync("systemctl restart ssh");
    } else {
      await execAsync("systemctl disable --now ssh 2>/dev/null").catch(()=>{});
    }
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:"Erreur SSH : "+e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  OPTIONS RÉGIONALES — Paramètres > Options régional
//  Seul le français est disponible pour le moment (interface WebUI non
//  internationalisée) — seule la langue d'affichage (locale système) a un
//  effet réel ; langue de notification et page de code restent informatifs.
// ══════════════════════════════════════════════════════════════════════════════
app.get("/api/system/locale", auth, async(req,res)=>{
  try {
    const { stdout } = await execAsync("localectl status 2>/dev/null").catch(()=>({stdout:""}));
    const m = stdout.match(/LANG=(\S+)/);
    res.json({ lang: m ? m[1] : "fr_FR.UTF-8" });
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/system/locale", auth, async(req,res)=>{
  try {
    await execAsync(`localectl set-locale LANG=fr_FR.UTF-8`);
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ── Heure (sous-onglet "Heure" d'Options régional) ──────────────────────────
app.get("/api/system/time", auth, async(req,res)=>{
  try {
    const { stdout } = await execAsync("timedatectl show -p Timezone -p NTPSynchronized --value 2>/dev/null");
    const [timezone] = stdout.split("\n").filter(Boolean);
    const localTime = (await execAsync("date '+%Y-%m-%d %H:%M:%S'").catch(()=>({stdout:""}))).stdout.trim();
    res.json({ timezone: timezone || "Europe/Paris", localTime });
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.get("/api/system/timezones", auth, async(req,res)=>{
  try {
    const { stdout } = await execAsync("timedatectl list-timezones 2>/dev/null");
    res.json(stdout.split("\n").filter(Boolean));
  } catch { res.json(["Europe/Paris"]); }
});
app.post("/api/system/time", auth, async(req,res)=>{
  const tz = (req.body.timezone||"").replace(/[^a-zA-Z0-9/_-]/g,"");
  if (!tz) return res.status(400).json({error:"Fuseau horaire requis"});
  try {
    await execAsync(`timedatectl set-timezone ${sh(tz)}`);
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ── Service NTP (sous-onglet "Service NTP" d'Options régional) ─────────────
const TIMESYNCD_CONFIG = "/etc/systemd/timesyncd.conf";
app.get("/api/system/ntp", auth, async(req,res)=>{
  try {
    const available = await execAsync("command -v timedatectl").then(()=>fs.existsSync("/lib/systemd/systemd-timesyncd")||fs.existsSync("/usr/lib/systemd/systemd-timesyncd")).catch(()=>false);
    const active = (await execAsync("timedatectl show -p NTP --value 2>/dev/null").catch(()=>({stdout:"no"}))).stdout.trim()==="yes";
    let server = "";
    try {
      const conf = fs.readFileSync(TIMESYNCD_CONFIG,"utf8");
      const m = conf.match(/^[ \t]*NTP[ \t]*=[ \t]*(.*)$/m);
      if (m) server = m[1].trim();
    } catch {}
    res.json({ available, active, server: server || "" });
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/system/ntp", auth, async(req,res)=>{
  const available = fs.existsSync("/lib/systemd/systemd-timesyncd")||fs.existsSync("/usr/lib/systemd/systemd-timesyncd");
  if (!available) return res.status(503).json({error:"systemd-timesyncd n'est pas installé sur cette machine (environnement de test)."});
  const server = String(req.body.server||"").trim().replace(/[^a-zA-Z0-9.\s-]/g,"");
  try {
    let conf = fs.existsSync(TIMESYNCD_CONFIG) ? fs.readFileSync(TIMESYNCD_CONFIG,"utf8") : "[Time]\n";
    if (!/\[Time\]/.test(conf)) conf += "\n[Time]\n";
    conf = /^[ \t]*#?[ \t]*NTP[ \t]*=/m.test(conf) ? conf.replace(/^[ \t]*#?[ \t]*NTP[ \t]*=.*$/m, `NTP=${server}`) : conf.replace(/\[Time\]/, `[Time]\nNTP=${server}`);
    fs.writeFileSync(TIMESYNCD_CONFIG, conf);
    await execAsync(`timedatectl set-ntp ${req.body.active ? "true" : "false"}`);
    await execAsync("systemctl restart systemd-timesyncd").catch(()=>{});
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  NOTIFICATIONS PAR E-MAIL — Paramètres > Notifications > E-mail
//  Envoi réel via le client SMTP intégré à curl (déjà présent dans l'ISO,
//  pas de dépendance npm supplémentaire type nodemailer nécessaire).
// ══════════════════════════════════════════════════════════════════════════════
const EMAIL_NOTIF_CONFIG = `${CFG}/notifications-email.json`;
function loadEmailNotifConfig() {
  try { return JSON.parse(fs.readFileSync(EMAIL_NOTIF_CONFIG,"utf8")); }
  catch { return { enabled:false, provider:"custom", smtpHost:"", smtpPort:"587", authRequired:true, username:"", password:"", tlsRequired:true, senderName:"", senderEmail:"" }; }
}
function saveEmailNotifConfig(c) {
  fs.mkdirSync(CFG,{recursive:true});
  fs.writeFileSync(EMAIL_NOTIF_CONFIG, JSON.stringify(c,null,2), {mode:0o600});
}

app.get("/api/notifications/email", auth, (req,res)=>{
  const { password, ...rest } = loadEmailNotifConfig();
  res.json({ ...rest, hasPassword: !!password });
});

app.post("/api/notifications/email", auth, (req,res)=>{
  const prev = loadEmailNotifConfig();
  const b = req.body;
  const next = {
    enabled: !!b.enabled,
    provider: "custom",
    smtpHost: String(b.smtpHost||"").trim(),
    smtpPort: String(b.smtpPort||"587").trim(),
    authRequired: !!b.authRequired,
    username: String(b.username||"").trim(),
    // Champ vide = on garde le mot de passe déjà enregistré (comme les
    // remotes de sauvegarde) plutôt que d'écraser avec une valeur vide.
    password: b.password ? b.password : prev.password,
    tlsRequired: !!b.tlsRequired,
    senderName: String(b.senderName||"").trim(),
    senderEmail: String(b.senderEmail||"").trim(),
  };
  saveEmailNotifConfig(next);
  res.json({ok:true});
});

function buildTestEmail({senderName, senderEmail}, to) {
  const date = new Date().toUTCString();
  return `From: ${senderName ? `${senderName} <${senderEmail}>` : senderEmail}
To: ${to}
Subject: Test de notification GravityOS
Date: ${date}

Ceci est un e-mail de test envoye depuis Parametres > Notifications > E-mail sur GravityOS.
Si vous recevez ce message, la configuration SMTP fonctionne correctement.
`;
}

app.post("/api/notifications/email/test", auth, async(req,res)=>{
  const c = loadEmailNotifConfig();
  if (!c.smtpHost || !c.senderEmail) return res.status(400).json({error:"Serveur SMTP et adresse e-mail de l'expéditeur requis"});
  const to = String(req.body.to||"").trim() || c.senderEmail;
  const tmp = path.join("/tmp", `gravity-test-mail-${crypto.randomBytes(6).toString("hex")}.eml`);
  try {
    fs.writeFileSync(tmp, buildTestEmail(c, to));
    const tlsFlag = c.tlsRequired ? "--ssl-reqd" : "";
    const authFlag = c.authRequired && c.username ? `--user ${sh(`${c.username}:${c.password}`)}` : "";
    const cmd = `curl -sS --url ${sh(`smtp://${c.smtpHost}:${c.smtpPort}`)} --mail-from ${sh(c.senderEmail)} --mail-rcpt ${sh(to)} --upload-file ${sh(tmp)} ${authFlag} ${tlsFlag}`;
    await execAsync(cmd);
    res.json({ok:true, to});
  } catch(e){ res.status(500).json({error:"Échec de l'envoi : "+(e.stderr||e.message).toString().trim()}); }
  finally { fs.unlink(tmp, ()=>{}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  NOTIFICATIONS PERSISTANTES (cloche de la barre du haut)
//  Écrites par le serveur (tâches planifiées, même sans session ouverte) dans
//  /etc/gravity/notifications.json ; la WebUI les relit à la connexion puis
//  régulièrement. Une notification avec la même `key` est mise à jour au lieu
//  d'être dupliquée, et ne redevient « non lue » que si son contenu change.
// ══════════════════════════════════════════════════════════════════════════════
const NOTIF_FILE = `${CFG}/notifications.json`;
// Où mène un clic sur la notification (ouvre l'application concernée dans la WebUI).
// appId = identifiant d'application du registre ; params : section de Paramètres, fiche du Magasin…
const NOTIF_ACTION = {
  updates: { appId: "settings", params: { section: "updates" }, label: "Ouvrir les mises à jour" },
  scheduling: { appId: "settings", params: { section: "scheduling" }, label: "Voir la planification" },
  docker: { appId: "docker", label: "Ouvrir Docker" },
  backup: { appId: "backup", label: "Ouvrir Sauvegarde" },
};
function loadNotifs() {
  try { const a = JSON.parse(fs.readFileSync(NOTIF_FILE, "utf8")); return Array.isArray(a) ? a : []; }
  catch { return []; }
}
function saveNotifs(list) {
  fs.mkdirSync(CFG, { recursive: true });
  fs.writeFileSync(NOTIF_FILE, JSON.stringify(list.slice(0, 100), null, 2), { mode: 0o600 });
}
// E-mail (si configuré et activé dans Paramètres > Notifications) : envoyé à
// l'adresse de l'expéditeur. Sujet et corps encodés en base64 (UTF-8, et aucune
// injection d'en-tête possible via un nom de tâche). Le corps ne reprend jamais
// le journal d'une tâche (il peut contenir des secrets) : seulement un résumé.
async function sendNotificationEmail(subject, body) {
  const c = loadEmailNotifConfig();
  if (!c.enabled || !c.smtpHost || !c.senderEmail) return false;
  const b64 = (t) => Buffer.from(t, "utf8").toString("base64");
  const wrap = (t) => b64(t).replace(/(.{76})/g, "$1\r\n");
  const from = c.senderName ? `=?UTF-8?B?${b64(c.senderName)}?= <${c.senderEmail}>` : c.senderEmail;
  const mail = [
    `From: ${from}`, `To: ${c.senderEmail}`, `Subject: =?UTF-8?B?${b64("GravityOS : " + subject)}?=`,
    `Date: ${new Date().toUTCString()}`, "MIME-Version: 1.0", "Content-Type: text/plain; charset=UTF-8",
    "Content-Transfer-Encoding: base64", "", wrap(body), "",
  ].join("\r\n");
  const tmp = path.join("/tmp", `gravity-notif-mail-${crypto.randomBytes(6).toString("hex")}.eml`);
  try {
    fs.writeFileSync(tmp, mail, { mode: 0o600 });
    const tlsFlag = c.tlsRequired ? "--ssl-reqd" : "";
    const authFlag = c.authRequired && c.username ? `--user ${sh(`${c.username}:${c.password}`)}` : "";
    await execAsync(`curl -sS --max-time 30 --url ${sh(`smtp://${c.smtpHost}:${c.smtpPort}`)} --mail-from ${sh(c.senderEmail)} --mail-rcpt ${sh(c.senderEmail)} --upload-file ${sh(tmp)} ${authFlag} ${tlsFlag}`);
    return true;
  } finally { fs.unlink(tmp, () => {}); }
}
// Ne doit jamais faire échouer l'appelant (une tâche planifiée, par exemple).
function pushNotification({ key, type = "info", title, message = "", emailBody, action }) {
  try {
    const list = loadNotifs();
    const now = new Date().toISOString();
    const i = key ? list.findIndex(n => n.key === key) : -1;
    let changed = true;
    if (i >= 0) {
      const old = list[i];
      changed = old.title !== title || old.message !== message || old.type !== type;
      if (changed) { list.splice(i, 1); list.unshift({ ...old, type, title, message, action: action || null, time: now, read: false }); }
    } else {
      list.unshift({ id: crypto.randomBytes(6).toString("hex"), key: key || null, type, title, message, action: action || null, time: now, read: false });
    }
    if (!changed) return;
    saveNotifs(list);
    sendNotificationEmail(title, emailBody || message).catch(e => console.error("E-mail de notification :", String(e.stderr || "échec de l'envoi").trim().split(/\r?\n/)[0])); // pas e.message : il contient la commande, donc l'identifiant SMTP
  } catch (e) { console.error("Notification :", e.message); }
}
// Le problème a disparu (mises à jour installées, tâche de nouveau en succès…).
function resolveNotification(key) {
  try {
    const list = loadNotifs();
    const kept = list.filter(n => n.key !== key);
    if (kept.length !== list.length) saveNotifs(kept);
  } catch {}
}
app.get("/api/notifications", auth, (req, res) => res.json(loadNotifs()));
app.post("/api/notifications/read", auth, (req, res) => {
  const ids = Array.isArray(req.body?.ids) ? req.body.ids : null;
  const list = loadNotifs();
  for (const n of list) if (!ids || ids.includes(n.id)) n.read = true;
  saveNotifs(list);
  res.json({ ok: true });
});
app.delete("/api/notifications", auth, (req, res) => {
  const id = req.query.id ? String(req.query.id) : null;
  saveNotifs(id ? loadNotifs().filter(n => n.id !== id) : []);
  res.json({ ok: true });
});

// ══════════════════════════════════════════════════════════════════════════════
//  DOCKER
// ══════════════════════════════════════════════════════════════════════════════

// Certaines images du catalogue sont épinglées par tag ET par digest dans
// leur docker-compose.yml (ex: "image: repo:0.17.2@sha256:...") pour figer
// une version précise sans dépendre d'un tag flottant réécrit en amont côté
// registre — mais Docker ne crée alors AUCUNE entrée RepoTags pour l'image
// tirée (seulement RepoDigests), qui apparaît "orpheline" dans l'onglet
// Images dès la toute première installation, jamais à cause d'un pull
// répété (cas découvert et confirmé réellement avec Frigate : `docker pull
// repo:tag@sha256:...` puis `docker images` → tag "<none>"). Un simple
// "docker tag" sur la référence par digest, déjà résolvable localement une
// fois l'image tirée, lui redonne son nom lisible.
function retagPinnedImagesCmd(composeYaml) {
  const matches = [...composeYaml.matchAll(/image:\s*(\S+):(\S+)@(sha256:[0-9a-f]{64})/g)];
  return matches.map(([, repo, tag, digest]) => `docker tag ${sh(`${repo}@${digest}`)} ${sh(`${repo}:${tag}`)} 2>/dev/null || true`).join(" ; ");
}
// Réapplique le nom lisible (repo:tag) des images épinglées par empreinte de
// tous les projets Compose — sans ça, une image tirée par "repo:tag@sha256:..."
// n'a AUCUN nom et s'affiche comme "orpheline" alors qu'un conteneur l'utilise
// (cas après la migration overlay2, qui a re-tiré les images sans ce re-tag).
async function retagAllComposeImages() {
  try {
    for (const st of allStacks()) {
      const cmd = retagPinnedImagesForDir(st.dir);
      if (cmd) await execAsync(cmd).catch(() => {});
    }
  } catch {}
}
setTimeout(retagAllComposeImages, 20000).unref();
function retagPinnedImagesForDir(dir) {
  try { return retagPinnedImagesCmd(fs.readFileSync(path.join(dir, "docker-compose.yml"), "utf8")); }
  catch { return ""; }
}
// Construit la commande complète d'un "docker compose up" (avec ses
// éventuels retags) — regroupée dans un bloc { ...; } pour que 2>&1
// s'applique à toutes les étapes, pas seulement à la dernière.
function composeUpCmd(dir, composeArgs, retag) {
  const steps = [`cd ${sh(dir)}`, `${composeCmd()} ${composeArgs}`];
  if (retag) steps.push(retag);
  return `{ ${steps.join(" && ")} ; } 2>&1`;
}

// ── Emplacement des projets Compose ──────────────────────────────────────────
// Par défaut un projet vit dans <Volume 1>/Docker/<nom>. Il peut être créé
// ailleurs (<Volume X>/Docker/<sous-dossier>) : son emplacement est alors
// mémorisé ici, et toutes les actions sur le projet passent par stackDir().
// Le nom du projet Compose est fixé par COMPOSE_PROJECT_NAME dans son .env
// (sinon Compose prendrait le nom du dossier, et le suivi par nom casserait).
const STACK_LOCATIONS_FILE = `${CFG}/stack-locations.json`;
function loadStackLocations(){ try { return JSON.parse(fs.readFileSync(STACK_LOCATIONS_FILE,"utf8")); } catch { return {}; } }
function saveStackLocations(m){ fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(STACK_LOCATIONS_FILE, JSON.stringify(m,null,2)); }
function stackDir(name) {
  const clean = String(name).replace(/[^a-zA-Z0-9_-]/g,"");
  return loadStackLocations()[clean] || path.join(COMPOSE_DIR, clean);
}
// Tous les projets connus (dossier par défaut + emplacements mémorisés)
function allStacks() {
  const out = new Map();
  try { for (const d of fs.readdirSync(COMPOSE_DIR)) out.set(d, path.join(COMPOSE_DIR, d)); } catch {}
  for (const [n, dir] of Object.entries(loadStackLocations())) out.set(n, dir);
  return [...out.entries()].map(([name, dir]) => ({ name, dir })).filter(x => fs.existsSync(path.join(x.dir, "docker-compose.yml")));
}

// ── docker compose (v2 "docker compose" si dispo, sinon "docker-compose" v1) ──
let COMPOSE_CMD = null;
// Docker Compose v1 (paquet « docker-compose » de Debian 12) est abandonné et REFUSE la syntaxe actuelle des
// projets : clé « name: » en tête de fichier, booléens non quotés dans environment (« LOGFLARE_SINGLE_TENANT:
// true contains true, which is an invalid type »)… On installe donc le plugin officiel v2 (binaire statique)
// s'il manque : `docker compose` est alors utilisé à la place de `docker-compose`.
const COMPOSE_PLUGIN_DIR = "/usr/local/lib/docker/cli-plugins";
async function ensureComposeV2(dir = COMPOSE_PLUGIN_DIR) {
  const dst = path.join(dir, "docker-compose"), tmp = dst + ".part";
  try {
    if (await execAsync("docker compose version").then(() => true, () => false)) return false;
    if (!(await execAsync("command -v docker").then(() => true, () => false))) return false;
    const arch = { x86_64: "x86_64", aarch64: "aarch64", armv7l: "armv7" }[(await execAsync("uname -m")).stdout.trim()];
    if (!arch) return false;
    fs.mkdirSync(dir, { recursive: true });
    await execAsync(`curl -fsSL --retry 2 -m 300 -o ${sh(tmp)} https://github.com/docker/compose/releases/latest/download/docker-compose-linux-${arch}`);
    fs.chmodSync(tmp, 0o755);
    await execAsync(`${sh(tmp)} version`); // le binaire téléchargé fonctionne ?
    fs.renameSync(tmp, dst);
    COMPOSE_CMD = null; // recalculé au prochain appel
    const ok = await execAsync("docker compose version").then(() => true, () => false);
    if (ok) {
      console.log("Docker Compose v2 installé (plugin officiel)");
      pushNotification({ key: "compose-v2", type: "info", title: "Docker Compose mis à jour (v2)", message: "Les projets au format actuel (clé « name: », booléens dans environment…) sont maintenant acceptés." });
    }
    return ok;
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch {}
    console.error("Docker Compose v2 non installé :", String(e.stderr || e.message).trim().split("\n")[0]);
    return false;
  }
}
function composeCmd() {
  if (COMPOSE_CMD) return COMPOSE_CMD;
  try { execSync("docker compose version", {stdio:"ignore"}); COMPOSE_CMD = "docker compose"; }
  catch { COMPOSE_CMD = "docker-compose"; }
  return COMPOSE_CMD;
}
// Sous Volume 1 (et non plus /srv/docker/compose, un dossier hors des volumes
// donc invisible/inaccessible depuis l'app Fichiers) — demande explicite de
// l'utilisateur, notamment pour retrouver facilement le docker-compose.yml et
// les données persistantes d'une app du Magasin (ex: /srv/volumes/volume1/
// Docker/store-romm). S'applique à TOUS les projets Compose, pas seulement
// ceux du Magasin (mêmes stacks listées dans l'onglet "Projets" de l'app
// Docker) — cohérence : un seul et même dossier de stockage pour tous.
const COMPOSE_DIR = path.join(volume1Path(), "Docker");
// Migration one-shot : une installation existante peut avoir ses stacks sous
// l'ancien chemin — on les déplace plutôt que de les rendre invisibles.
(function migrateComposeDir(){
  const legacy = "/srv/docker/compose";
  try {
    if (fs.existsSync(legacy) && !fs.existsSync(COMPOSE_DIR)) {
      fs.mkdirSync(path.dirname(COMPOSE_DIR), {recursive:true});
      fs.renameSync(legacy, COMPOSE_DIR);
    }
  } catch (e) { console.error("Migration COMPOSE_DIR échouée:", e.message); }
})();

// ── Conteneurs ──────────────────────────────────────────────────────────────
// `docker stats` donne un %CPU relatif à UN seul cœur (convention Linux/
// Docker, la même que `top` — 100% = un cœur saturé, jusqu'à N×100% sur une
// machine à N cœurs) : un conteneur peut donc afficher un % plus élevé que
// le widget "Moniteur de ressources" (qui lui est relatif à la machine
// entière, `si.currentLoad()`), même s'il consomme en réalité moins que la
// charge globale — source de confusion réelle signalée par un utilisateur.
// Ramené ici à la même échelle "machine entière" en divisant par le nombre
// de cœurs, pour qu'un conteneur seul ne puisse jamais dépasser le %
// affiché par le widget global.
const CPU_CORES = os.cpus().length || 1;
app.get("/api/containers", auth, async(req,res)=>{
  if(!docker) return res.json([]);
  try {
    const cs = await docker.listContainers({all:true});
    // Stats CPU/RAM en un seul appel `docker stats` (bien plus rapide que
    // d'interroger chaque conteneur individuellement via l'API Docker)
    let statsById = {};
    if (cs.some(c=>c.State==="running")) {
      try {
        const {stdout} = await execAsync(`docker stats --no-stream --format "{{.ID}}|{{.CPUPerc}}|{{.MemUsage}}|{{.MemPerc}}" 2>/dev/null`);
        for (const line of stdout.trim().split("\n").filter(Boolean)) {
          const [id,rawCpu,mem,memPct] = line.split("|");
          const cpuNum = parseFloat(rawCpu);
          const cpu = Number.isFinite(cpuNum) ? `${(cpuNum / CPU_CORES).toFixed(2)}%` : rawCpu;
          statsById[id] = { cpu, mem, memPct };
        }
      } catch {}
    }
    res.json(cs.map(c=>{
      const shortId = c.Id.slice(0,12);
      const st = Object.entries(statsById).find(([k])=>shortId.startsWith(k))?.[1];
      return {
        id: shortId,
        name: c.Names[0]?.replace("/",""),
        image: c.Image,
        state: c.State,
        status: c.Status,
        ports: c.Ports.map(p=>`${p.PublicPort||""}:${p.PrivatePort}`).filter(p=>p!==":").join(", "),
        cpu: st?.cpu || null,
        mem: st?.mem || null,
        memPct: st?.memPct || null,
        composeProject: c.Labels?.["com.docker.compose.project"] || null,
        composeService: c.Labels?.["com.docker.compose.service"] || null
      };
    }));
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Docker répond HTTP 304 (pas une vraie erreur, "déjà dans l'état demandé")
// quand on démarre un conteneur déjà démarré ou qu'on en arrête un déjà
// arrêté — dockerode le rejette quand même comme n'importe quel code non-2xx,
// ce qui remontait un "Action impossible" trompeur à l'utilisateur alors que
// le conteneur était en réalité déjà dans l'état voulu (souvent une simple
// course entre la liste affichée et le clic — le conteneur a redémarré tout
// seul entre-temps, ex. politique "restart" en boucle de crash). Traité
// comme un succès plutôt qu'une erreur.
app.post("/api/containers/:id/start", auth, async(req,res)=>{
  try{await docker.getContainer(req.params.id).start();res.json({ok:true});}
  catch(e){ if(e.statusCode===304) return res.json({ok:true}); res.status(500).json({error:e.message}); }
});
app.post("/api/containers/:id/stop", auth, async(req,res)=>{
  try{await docker.getContainer(req.params.id).stop();res.json({ok:true});}
  catch(e){ if(e.statusCode===304) return res.json({ok:true}); res.status(500).json({error:e.message}); }
});
app.post("/api/containers/:id/restart", auth, async(req,res)=>{try{await docker.getContainer(req.params.id).restart();res.json({ok:true});}catch(e){res.status(500).json({error:e.message});}});
// "Forcer l'arrêt" — SIGKILL immédiat plutôt que le SIGTERM+délai de grâce de
// /stop, pour un conteneur qui ne répond plus (demande explicite de l'utilisateur).
app.post("/api/containers/:id/kill", auth, async(req,res)=>{
  try{await docker.getContainer(req.params.id).kill();res.json({ok:true});}
  catch(e){ if(e.statusCode===304 || e.statusCode===409) return res.json({ok:true}); res.status(500).json({error:e.message}); }
});
app.delete("/api/containers/:id",       auth, async(req,res)=>{try{await docker.getContainer(req.params.id).remove({force:true});res.json({ok:true});}catch(e){res.status(500).json({error:e.message});}});
app.get("/api/containers/:id/logs", auth, async(req,res)=>{
  try { const {stdout} = await execAsync(`docker logs --tail 300 ${sh(req.params.id)} 2>&1`); res.type("text/plain").send(stdout); }
  catch(e){ res.status(500).json({error:e.message}); }
});
// Détail complet d'un conteneur — onglets "Général" (infos) et
// "Configuration" (formulaire pré-rempli, éditable seulement si le
// conteneur n'appartient à aucun stack et est arrêté) du détail conteneur.
app.get("/api/containers/:id/inspect", auth, async(req,res)=>{
  if(!docker) return res.status(500).json({error:"Docker indisponible"});
  try {
    const c = docker.getContainer(req.params.id);
    const d = await c.inspect();
    const portBindings = d.HostConfig?.PortBindings || {};
    const ports = Object.entries(portBindings).flatMap(([containerPort, bindings]) =>
      (bindings || []).map(b => ({ host: b.HostPort, container: containerPort.split("/")[0], proto: containerPort.split("/")[1] || "tcp" })));
    const volumes = (d.Mounts || []).filter(m => m.Type === "bind").map(m => ({ host: m.Source, container: m.Destination, ro: !m.RW }));
    const env = (d.Config?.Env || []).map(e => { const i = e.indexOf("="); return { key: e.slice(0,i), value: e.slice(i+1) }; });
    res.json({
      id: d.Id.slice(0,12),
      name: d.Name.replace(/^\//,""),
      image: d.Config?.Image,
      state: d.State?.Status,
      created: d.Created,
      startedAt: d.State?.StartedAt,
      restartPolicy: d.HostConfig?.RestartPolicy?.Name || "no",
      restartCount: d.RestartCount,
      network: Object.keys(d.NetworkSettings?.Networks || {})[0] || null,
      command: (d.Config?.Cmd || []).join(" "),
      composeProject: d.Config?.Labels?.["com.docker.compose.project"] || null,
      ports, volumes, env,
    });
  } catch(e){ res.status(404).json({error:"Conteneur introuvable"}); }
});

// Créer un conteneur (wizard) — image + nom + ports + volumes + env + politique de redémarrage
// Vérifie si un port hôte est déjà occupé (autre conteneur, ou tout autre
// service du NAS) — utilisé par le wizard pour surligner en rouge en direct
app.get("/api/docker/port-check", auth, async(req,res)=>{
  const port = parseInt(req.query.port,10);
  if(!port || port<1 || port>65535) return res.status(400).json({error:"Port invalide"});
  try {
    const {stdout} = await execAsync(`ss -tuln 2>/dev/null | awk '{print $5}' | grep -E ":${port}$" | head -1`);
    res.json({available: !stdout.trim(), port});
  } catch { res.json({available:true, port}); } // en cas d'erreur, ne pas bloquer l'utilisateur
});

app.post("/api/docker/containers/create", auth, (req,res)=>{
  const { image, name, ports, volumes, env, restartPolicy, network, command, replaceId } = req.body;
  if(!image || !/^[a-zA-Z0-9._\-\/:]+$/.test(image)) return res.status(400).json({error:"Image invalide"});
  if(replaceId !== undefined && !/^[a-zA-Z0-9_.-]+$/.test(String(replaceId))) return res.status(400).json({error:"Conteneur à remplacer invalide"});
  try {
    const args = ["run","-d"];
    if(name) args.push("--name", sh(name.replace(/[^a-zA-Z0-9_.-]/g,"")));
    args.push("--restart", sh(["always","unless-stopped","on-failure","no"].includes(restartPolicy)?restartPolicy:"unless-stopped"));
    if(network) args.push("--network", sh(network.replace(/[^a-zA-Z0-9_.-]/g,"")));
    for(const p of (ports||[])) if(p.host && p.container) args.push("-p", sh(`${p.host}:${p.container}${p.proto==="udp"?"/udp":""}`));
    for(const v of (volumes||[])) if(v.host && v.container) args.push("-v", sh(`${v.host}:${v.container}${v.ro?":ro":""}`));
    for(const e of (env||[])) if(e.key) args.push("-e", sh(`${e.key}=${e.value||""}`));
    args.push(sh(image));
    if(command && command.trim()) args.push(command.trim());
    let cmd = `docker ${args.join(" ")} 2>&1`;
    if (replaceId !== undefined) {
      // Édition d'un conteneur : l'ancien est arrêté et renommé (pas supprimé)
      // avant de créer le nouveau ; s'il échoue, l'ancien est remis en place et
      // redémarré — l'ancien flux le supprimait d'abord, donc un échec de
      // création le faisait disparaître pour de bon.
      const oldRef = sh(String(replaceId));
      const finalName = name ? name.replace(/[^a-zA-Z0-9_.-]/g,"") : "";
      const tmp = `gravity-old-${Date.now()}`;
      cmd = `docker stop ${oldRef} >/dev/null 2>&1; docker rename ${oldRef} ${tmp} || exit 1
if docker ${args.join(" ")} 2>&1; then
  docker rm -f ${tmp} >/dev/null 2>&1
else
  echo "Échec de la création : restauration de l'ancien conteneur"
  ${finalName ? `docker rename ${tmp} ${sh(finalName)} && docker start ${sh(finalName)} >/dev/null 2>&1` : `docker start ${tmp} >/dev/null 2>&1`}
  exit 1
fi`;
    }
    const jobId = runJob(cmd);
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// Configuration par défaut d'une image (ports EXPOSE, dossiers VOLUME) —
// préremplit l'assistant de création. Vide si l'image n'est pas encore locale.
app.get("/api/docker/images/config", auth, async(req,res)=>{
  const ref = req.query.ref;
  if(!ref || !/^[a-zA-Z0-9._\-\/:]+$/.test(ref)) return res.status(400).json({error:"Image invalide"});
  try {
    const {stdout} = await execAsync(`docker image inspect ${sh(ref)} --format '{{json .Config}}' 2>/dev/null`);
    const cfg = JSON.parse(stdout.trim() || "{}") || {};
    const ports = Object.keys(cfg.ExposedPorts || {}).map(k => { const [port, proto] = k.split("/"); return { port, proto: proto || "tcp" }; });
    const volumes = Object.keys(cfg.Volumes || {});
    res.json({ local: true, ports, volumes });
  } catch { res.json({ local: false, ports: [], volumes: [] }); }
});

// Ports exposés déclarés par une image (Dockerfile EXPOSE) — pour préremplir
// le wizard de création de conteneur avec des suggestions de ports pertinentes
app.get("/api/docker/images/ports", auth, async(req,res)=>{
  const ref = req.query.ref;
  if(!ref || !/^[a-zA-Z0-9._\-\/:]+$/.test(ref)) return res.status(400).json({error:"Image invalide"});
  try {
    const {stdout} = await execAsync(`docker image inspect ${sh(ref)} --format '{{json .Config.ExposedPorts}}' 2>/dev/null`);
    const exposed = JSON.parse(stdout.trim()||"{}") || {};
    // clés du type "80/tcp" → {port:"80", proto:"tcp"}
    const ports = Object.keys(exposed).map(k=>{ const [port,proto]=k.split("/"); return {port, proto:proto||"tcp"}; });
    res.json(ports);
  } catch(e){ res.json([]); } // image pas encore locale (pas tirée) — pas une erreur bloquante
});

// ── Images ────────────────────────────────────────────────────────────────
app.get("/api/docker/images", auth, async(req,res)=>{
  if(!docker) return res.json([]);
  try {
    const [imgs, allContainers] = await Promise.all([docker.listImages(), docker.listContainers({all:true}).catch(()=>[])]);
    const usedIds = new Set(allContainers.map(c => c.ImageID));
    res.json(imgs.map(i=>{
      const inUse = usedIds.has(i.Id);
      const tag = i.RepoTags?.[0];
      if (tag) {
        const sep = tag.lastIndexOf(":");
        return { id:i.Id.replace("sha256:","").slice(0,12), repo:tag.slice(0,sep), tag:tag.slice(sep+1), size:i.Size, created:i.Created, dangling:false, inUse };
      }
      // Image "orpheline" — un tag repris par une image plus récente après un
      // pull (mise à jour), ou couche intermédiaire de build ; RepoTags est
      // alors vide côté Docker (affiché "<none>:<none>" par `docker images`).
      // RepoDigests garde trace du dépôt d'origine quand elle existe encore.
      const digestRef = i.RepoDigests?.[0];
      const repo = digestRef ? digestRef.slice(0, digestRef.lastIndexOf("@")) : null;
      return { id:i.Id.replace("sha256:","").slice(0,12), repo, tag:null, size:i.Size, created:i.Created, dangling:true, inUse };
    }));
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/docker/images/pull", auth, (req,res)=>{
  const { image } = req.body;
  if(!image || !/^[a-zA-Z0-9._\-\/:]+$/.test(image)) return res.status(400).json({error:"Nom d'image invalide"});
  const jobId = runJob(`docker pull ${sh(image)} 2>&1`);
  res.json({ok:true, jobId});
});
// Vérifie si une nouvelle version de l'image est disponible sur le registre —
// même principe que checkDockerImageUpdates() (tâche planifiée système) : un
// "docker pull" ne perturbe jamais un conteneur déjà démarré, seule une
// recréation applique l'image mise à jour (bouton "Mettre à jour" séparé).
app.get("/api/docker/images/check-update", auth, async(req,res)=>{
  const ref = req.query.ref;
  if(!ref || !/^[a-zA-Z0-9._\-\/:]+$/.test(ref)) return res.status(400).json({error:"Image invalide"});
  if(!docker) return res.status(500).json({error:"Docker indisponible"});
  try {
    const before = await docker.getImage(ref).inspect().catch(()=>null);
    try { await execAsync(`docker pull ${sh(ref)} 2>&1`); }
    catch (pe) {
      // Image construite localement (docker build / "build:" dans un compose) :
      // jamais tirée d'un registre, donc aucun RepoDigest — rien à vérifier
      // en amont, ce n'est pas une erreur.
      if (before && !(before.RepoDigests||[]).length) return res.json({ hasUpdate:false, local:true });
      throw pe;
    }
    const after = await docker.getImage(ref).inspect().catch(()=>null);
    res.json({ hasUpdate: !!(before?.Id && after?.Id && before.Id !== after.Id) });
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Applique la mise à jour déjà téléchargée (voir check-update ci-dessus) à
// tous les conteneurs qui référencent directement cette image — recrée
// chaque projet Compose concerné (up -d --force-recreate) et chaque
// conteneur autonome à l'identique (mêmes ports/volumes/env/politique de
// redémarrage relus via inspect, comme "Recréer" dans le détail conteneur),
// pour ne perdre aucun réglage. Si l'image n'est utilisée par aucun
// conteneur, se contente de la télécharger.
app.post("/api/docker/images/update", auth, async(req,res)=>{
  const { ref } = req.body;
  if(!ref || !/^[a-zA-Z0-9._\-\/:]+$/.test(ref)) return res.status(400).json({error:"Image invalide"});
  if(!docker) return res.status(500).json({error:"Docker indisponible"});
  try {
    const containers = await docker.listContainers({all:true});
    const affected = containers.filter(c => c.Image === ref);
    const steps = [`echo "=== Telechargement de ${ref} ===" && docker pull ${sh(ref)}`];

    const projects = [...new Set(
      affected.filter(c => c.Labels?.["com.docker.compose.project"]).map(c => c.Labels["com.docker.compose.project"])
    )];
    for (const project of projects) {
      const dir = stackDir(project);
      if (fs.existsSync(path.join(dir,"docker-compose.yml"))) {
        const retag = retagPinnedImagesForDir(dir);
        steps.push(`echo "=== Recreation du projet ${project} ===" && cd ${sh(dir)} && ${composeCmd()} up -d --force-recreate${retag ? " && " + retag : ""}`);
      }
    }

    const standalone = affected.filter(c => !c.Labels?.["com.docker.compose.project"]);
    for (const c of standalone) {
      const d = await docker.getContainer(c.Id).inspect();
      const name = d.Name.replace(/^\//,"");
      const args = ["run","-d","--name", sh(name), "--restart", sh(d.HostConfig?.RestartPolicy?.Name || "unless-stopped")];
      const network = Object.keys(d.NetworkSettings?.Networks||{})[0];
      if (network && network !== "bridge") args.push("--network", sh(network));
      for (const [containerPort, bindings] of Object.entries(d.HostConfig?.PortBindings || {})) {
        const proto = containerPort.split("/")[1] || "tcp";
        for (const b of (bindings||[])) args.push("-p", sh(`${b.HostPort}:${containerPort.split("/")[0]}${proto==="udp"?"/udp":""}`));
      }
      for (const m of (d.Mounts||[])) if (m.Type === "bind") args.push("-v", sh(`${m.Source}:${m.Destination}${m.RW ? "" : ":ro"}`));
      for (const e of (d.Config?.Env||[])) args.push("-e", sh(e));
      args.push(sh(ref));
      // Chaque argument de la commande individuellement échappé (pas
      // rejoint puis poussé tel quel) — le CMD par défaut de nombreuses
      // images contient des métacaractères shell (ex: nginx = ["nginx",
      // "-g","daemon off;"], le ";" cassait la commande une fois passée
      // dans le script bash de ce job, repéré en testant cette fonction).
      for (const part of (d.Config?.Cmd || [])) args.push(sh(part));
      steps.push(`echo "=== Recreation du conteneur ${name} ===" && docker stop ${sh(c.Id)} >/dev/null 2>&1; docker rm ${sh(c.Id)} >/dev/null 2>&1; docker ${args.join(" ")}`);
    }

    // Regroupé dans un bloc { ...; } pour que 2>&1 s'applique à toutes les
    // étapes (pull + chaque recréation), pas seulement à la dernière.
    const jobId = runJob("{ " + steps.join(" ; ") + " ; } 2>&1");
    res.json({ok:true, jobId, containers: affected.length});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// ── Nettoyage Docker à la carte (fenêtre "Nettoyer" de l'onglet Images) ──────
// Aperçu de ce qui peut être supprimé, puis suppression de ce que l'utilisateur
// a coché. Volumes : seuls les volumes ANONYMES inutilisés (nom = 64 caractères
// hexadécimaux, créés automatiquement) — jamais un volume nommé.
const ANON_VOLUME_RE = /^[0-9a-f]{64}$/;
app.get("/api/docker/cleanup/preview", auth, async(req,res)=>{
  if(!docker) return res.status(500).json({error:"Docker indisponible"});
  try {
    const [imgs, containers, df] = await Promise.all([docker.listImages(), docker.listContainers({all:true}), docker.df()]);
    const usedImages = new Set(containers.map(c => c.ImageID));
    const unusedImages = imgs.filter(i => !usedImages.has(i.Id));
    const stopped = containers.filter(c => ["exited","created","dead"].includes(c.State));
    // Une fois les conteneurs arrêtés supprimés, leurs images deviennent inutilisées aussi
    const stoppedImageIds = new Set(stopped.map(c => c.ImageID));
    const runningImageIds = new Set(containers.filter(c => !stopped.includes(c)).map(c => c.ImageID));
    const extraImages = imgs.filter(i => stoppedImageIds.has(i.Id) && !runningImageIds.has(i.Id) && usedImages.has(i.Id));
    const unusedVolumes = (df.Volumes || []).filter(v => ANON_VOLUME_RE.test(v.Name) && v.UsageData && v.UsageData.RefCount === 0);
    res.json({
      images: { count: unusedImages.length, size: unusedImages.reduce((a, i) => a + (i.Size || 0), 0), names: unusedImages.map(i => i.RepoTags?.[0] || "<orpheline>").slice(0, 8),
                extraIfContainers: extraImages.length },
      buildCache: { size: await buildCacheReclaimable() },
      containers: { count: stopped.length, names: stopped.map(c => (c.Names?.[0] || "").replace(/^\//, "")).slice(0, 8) },
      volumes: { count: unusedVolumes.length, size: unusedVolumes.reduce((a, v) => a + Math.max(v.UsageData.Size || 0, 0), 0) },
    });
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/docker/cleanup", auth, async(req,res)=>{
  if(!docker) return res.status(500).json({error:"Docker indisponible"});
  const { images, buildCache, containers, volumes } = req.body || {};
  const result = { reclaimed: 0, containers: 0, images: 0, volumes: 0, buildCache: 0 };
  try {
    // Ordre : conteneurs d'abord (libère leurs images), puis images, volumes, cache
    if (containers) {
      const r = await docker.pruneContainers();
      result.containers = (r.ContainersDeleted || []).length;
      result.reclaimed += r.SpaceReclaimed || 0;
    }
    if (images) {
      const r = await docker.pruneImages({ filters: { dangling: { false: true } } });
      result.images = (r.ImagesDeleted || []).filter(x => x.Untagged || x.Deleted).length;
      result.reclaimed += r.SpaceReclaimed || 0;
    }
    if (volumes) {
      // Volumes anonymes seulement (filtre par défaut de l'API : pas les volumes nommés)
      const r = await docker.pruneVolumes();
      result.volumes = (r.VolumesDeleted || []).length;
      result.reclaimed += r.SpaceReclaimed || 0;
    }
    if (buildCache) {
      const before = await buildCacheReclaimable();
      if (before > 0) {
        await execAsync("docker builder prune -af 2>&1").catch(() => {});
        result.buildCache = Math.max(before - await buildCacheReclaimable(), 0);
        result.reclaimed += result.buildCache;
      }
    }
    res.json({ ok:true, ...result });
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.delete("/api/docker/images/:id", auth, async(req,res)=>{
  try { await docker.getImage(req.params.id).remove({force:true}); res.json({ok:true}); }
  catch(e){ res.status(500).json({error:e.message}); }
});

// ── Registre (Docker Hub) ────────────────────────────────────────────────────
app.get("/api/docker/search", auth, async(req,res)=>{
  const q = (req.query.q||"").trim();
  if(!q) return res.json([]);
  try {
    const r = await fetch(`https://hub.docker.com/v2/search/repositories/?query=${encodeURIComponent(q)}&page_size=20`);
    const d = await r.json();
    res.json((d.results||[]).map(x=>({ name:x.repo_name, description:x.short_description, stars:x.star_count, official:x.is_official, automated:x.is_automated })));
  } catch(e){ res.status(500).json({error:"Recherche impossible (pas d'accès internet ?) — "+e.message}); }
});

// ── Pilote de stockage Docker : migration vfs → overlay2 ─────────────────────
// Historiquement forcé à "vfs" (installations de test sous VirtualBox, sans
// overlay). vfs ne partage aucune couche entre images/conteneurs : chaque
// couche est une copie complète, l'espace disque explose (/var/lib/docker/vfs).
// overlay2 partage les couches. Docker ne relit pas les images/conteneurs d'un
// autre pilote : on déplace l'ancien dossier, on conserve /volumes (données
// des volumes nommés), on redémarre en overlay2 puis on recrée les projets
// Compose qui tournaient avant. Retour arrière automatique si overlay2 ne
// démarre pas.
function overlaySupported() {
  const has = () => { try { return /\boverlay\b/.test(fs.readFileSync("/proc/filesystems","utf8")); } catch { return false; } };
  if (has()) return true;
  try { execSync("modprobe overlay 2>/dev/null"); } catch {}
  return has();
}
app.get("/api/docker/storage", auth, async (req,res)=>{
  try {
    const { stdout } = await execAsync("docker info --format '{{.Driver}}' 2>/dev/null");
    const driver = stdout.trim() || null;
    const overlayOk = overlaySupported();
    res.json({ driver, overlayOk, needsMigration: driver==="vfs" && overlayOk });
  } catch { res.json({ driver:null, overlayOk:false, needsMigration:false }); }
});
app.post("/api/docker/storage/migrate", auth, async (req,res)=>{
  try {
    const { stdout } = await execAsync("docker info --format '{{.Driver}}|{{.DockerRootDir}}' 2>/dev/null");
    const [driver, root] = stdout.trim().split("|");
    if (driver !== "vfs") return res.status(400).json({error:`Le pilote actuel est déjà ${driver || "inconnu"}`});
    if (!root || !root.startsWith("/")) return res.status(500).json({error:"Dossier racine Docker introuvable"});
    if (!overlaySupported()) return res.status(400).json({error:"overlay2 n'est pas supporté par le noyau de cette machine — migration impossible"});
    const dj = "/etc/docker/daemon.json";
    let cfg = {};
    try { cfg = JSON.parse(fs.readFileSync(dj,"utf8")); } catch {}
    delete cfg["storage-driver"];
    fs.mkdirSync("/etc/docker", {recursive:true});
    if (fs.existsSync(dj)) fs.copyFileSync(dj, dj+".vfs-bak"); else fs.writeFileSync(dj+".vfs-bak", "{}");
    fs.writeFileSync(dj+".overlay2", JSON.stringify(cfg,null,2));
    // Projets Compose qui tournent actuellement (seuls ceux-là seront relancés)
    fs.mkdirSync(COMPOSE_DIR,{recursive:true});
    const running = [];
    for (const st of allStacks()) {
      if (await stackHasRunningContainer(st.name)) running.push(st.name);
    }
    const c = composeCmd();
    const recreate = running.map(d => `echo "--- Recréation de ${d} ---"; ( cd ${sh(stackDir(d))} && ${c} up -d --build ${retagPinnedImagesForDir(stackDir(d)) ? '&& ' + retagPinnedImagesForDir(stackDir(d)) : ''} ) || FAIL=1`).join("\n");
    const script = `echo "=== Migration du stockage Docker : vfs -> overlay2 ==="
ROOT=${sh(root)}
OLD="$ROOT.vfs-old"
FAIL=0
echo "Conteneurs hors projets Compose (à recréer manuellement, liste conservée) :"
docker ps -a --format '{{.Names}}\t{{.Image}}\t{{.Label "com.docker.compose.project"}}' | awk -F'\t' '$3==""{print "  - "$1" ("$2")"}' | tee ${sh(CFG+"/docker-migration-containers.txt")}
rollback() {
  echo "!!! overlay2 n'a pas démarré — retour arrière"
  systemctl stop docker docker.socket
  if [ -d "$ROOT/volumes" ]; then mv "$ROOT/volumes" "$OLD/volumes" || { echo "Retour arrière impossible (volumes) — rien supprimé"; exit 1; }; fi
  rm -rf "$ROOT"
  mv "$OLD" "$ROOT"
  mv ${sh(dj+".vfs-bak")} ${sh(dj)}
  systemctl start docker
  exit 1
}
echo "Arrêt de Docker..."
systemctl stop docker docker.socket || exit 1
mv "$ROOT" "$OLD" || { systemctl start docker; exit 1; }
mkdir -p "$ROOT"
[ -d "$OLD/volumes" ] && mv "$OLD/volumes" "$ROOT/volumes"
cp ${sh(dj+".overlay2")} ${sh(dj)}
echo "Démarrage de Docker en overlay2..."
systemctl start docker
sleep 4
[ "$(docker info --format '{{.Driver}}' 2>/dev/null)" = "overlay2" ] || rollback
echo "overlay2 actif ✓"
${recreate}
if [ "$FAIL" = "0" ]; then
  echo "Suppression de l'ancien stockage vfs (libère l'espace)..."
  rm -rf "$OLD"
  echo "=== Migration terminée ✓ ==="
else
  echo "!!! Certains projets n'ont pas pu être recréés — l'ancien stockage est conservé dans $OLD (à supprimer à la main une fois réglé)"
  exit 1
fi`;
    const jobId = runJob(script);
    res.json({ok:true, jobId, projects: running});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ── Docker Compose (stacks) ──────────────────────────────────────────────────
app.get("/api/docker/compose", auth, (req,res)=>{
  try {
    fs.mkdirSync(COMPOSE_DIR,{recursive:true});
    res.json(allStacks().map(x => x.name));
  } catch(e){ res.json([]); }
});
app.get("/api/docker/compose/:name", auth, (req,res)=>{
  try {
    const f = path.join(stackDir(req.params.name), "docker-compose.yml");
    res.type("text/plain").send(fs.readFileSync(f,"utf8"));
  } catch(e){ res.status(404).json({error:"Stack introuvable"}); }
});
app.get("/api/docker/compose/:name/env", auth, (req,res)=>{
  try {
    const f = path.join(stackDir(req.params.name), ".env");
    // COMPOSE_PROJECT_NAME est géré par GravityOS (projet hors dossier par défaut) : non affiché
    const text = fs.existsSync(f) ? fs.readFileSync(f,"utf8").split("\n").filter(l => !/^COMPOSE_PROJECT_NAME=/.test(l)).join("\n") : "";
    res.json({ env: text.trim() ? text.replace(/\n+$/,"") + "\n" : "" });
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/docker/compose", auth, async (req,res)=>{
  const { name, content, env, start, location } = req.body;
  if(!name || !/^[a-zA-Z0-9_-]+$/.test(name)) return res.status(400).json({error:"Nom de stack invalide (lettres/chiffres/-/_ uniquement)"});
  if(!content || !content.trim()) return res.status(400).json({error:"Contenu docker-compose.yml requis"});
  try {
    // Emplacement : <Volume X>/Docker/<sous-dossier> (défaut : Volume 1/Docker/<nom>)
    let dir = path.join(COMPOSE_DIR, name);
    let custom = false;
    if (location !== undefined && location !== null && location !== "") {
      const loc = path.resolve(String(location));
      const vols = await getVolumesList();
      const okRoot = vols.some(v => loc.startsWith(path.join(v.path, "Docker") + path.sep) && loc.slice(path.join(v.path, "Docker").length + 1).match(/^[^/\\]+$/));
      if (!okRoot || !/^[a-zA-Z0-9][a-zA-Z0-9 _.-]*$/.test(path.basename(loc)) || path.basename(loc).includes("..")) return res.status(400).json({error:"Emplacement invalide : <volume>/Docker/<sous-dossier> attendu"});
      custom = loc !== path.join(COMPOSE_DIR, name);
      dir = loc;
    }
    if (allStacks().some(x => x.name === name)) return res.status(409).json({error:"Un projet porte déjà ce nom"});
    fs.mkdirSync(dir,{recursive:true});
    if (fs.existsSync(path.join(dir,"docker-compose.yml"))) return res.status(409).json({error:"Ce dossier contient déjà un docker-compose.yml"});
    fs.writeFileSync(path.join(dir,"docker-compose.yml"), content);
    // Variables (.env) : Docker Compose le charge tout seul depuis le dossier du projet.
    // Projet hors du dossier par défaut : COMPOSE_PROJECT_NAME garde le nom du projet.
    let envText = typeof env === "string" && env.trim() ? (env.endsWith("\n") ? env : env + "\n") : "";
    if (custom && !/^COMPOSE_PROJECT_NAME=/m.test(envText)) envText += `COMPOSE_PROJECT_NAME=${name}\n`;
    if (envText) fs.writeFileSync(path.join(dir,".env"), envText, {mode:0o600});
    if (custom) { const m = loadStackLocations(); m[name] = dir; saveStackLocations(m); }
    // start === false : fichiers écrits, projet non démarré
    if (start === false) return res.json({ok:true, jobId:null});
    const jobId = runJob(composeUpCmd(dir, "up -d", retagPinnedImagesCmd(content)));
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Validation et analyse d'un docker-compose.yml avant création : Docker Compose
// lui-même lit le fichier (YAML, clés inconnues, références...) puis le rend
// normalisé — on en tire les services, images, ports publiés et dossiers montés.
app.post("/api/docker/compose/validate", auth, async(req,res)=>{
  const { content, env, name, location } = req.body || {};
  if(!content || !String(content).trim()) return res.json({valid:false, error:"Le fichier est vide", services:[]});
  const tmp = fs.mkdtempSync(path.join(require("os").tmpdir(), "gravity-compose-"));
  try {
    fs.writeFileSync(path.join(tmp,"docker-compose.yml"), content);
    if (typeof env === "string" && env.trim()) fs.writeFileSync(path.join(tmp,".env"), env);
    let json = null, errText = "";
    try {
      const {stdout} = await execAsync(`cd ${sh(tmp)} && ${composeCmd()} config --format json 2>&1`);
      json = JSON.parse(stdout);
    } catch(e) { errText = String(e.stdout || e.stderr || e.message || ""); }
    if (!json) {
      // compose v1 (pas de --format json) : simple validation de syntaxe
      try { await execAsync(`cd ${sh(tmp)} && ${composeCmd()} config -q 2>&1`); return res.json({valid:true, error:null, services:null}); }
      catch(e2) { errText = String(e2.stdout || e2.stderr || e2.message || errText); }
      // Docker Compose écrit « The Compose file … is invalid because: » puis la VRAIE raison sur les lignes
      // suivantes : on garde le message entier (limité), pas seulement la première ligne.
      const msg = errText.trim().split("\n").map(l => l.trimEnd()).filter(Boolean).slice(0, 8).join("\n").slice(0, 700) || "Fichier invalide";
      return res.json({valid:false, error:msg, services:[]});
    }
    const services = Object.entries(json.services || {}).map(([name, svc]) => ({
      name,
      image: svc.image || (svc.build ? "(construit localement)" : ""),
      ports: (svc.ports || []).map(p => ({ published: p.published ? String(p.published) : "", target: String(p.target), protocol: p.protocol || "tcp" })),
      // Les chemins relatifs (./data) sont résolus dans le dossier temporaire d'analyse :
      // on les ramène au dossier réel du futur projet
      volumes: (svc.volumes || []).filter(v => v.type === "bind").map(v => v.source.startsWith(tmp) ? (location ? path.resolve(String(location)) : path.join(COMPOSE_DIR, String(name || "").replace(/[^a-zA-Z0-9_-]/g,"") || "projet")) + v.source.slice(tmp.length) : v.source),
      hasBuild: !!svc.build,
    }));
    // Images déjà présentes sur le NAS (pas à télécharger)
    let local = new Set();
    try { local = new Set((await docker.listImages()).flatMap(i => i.RepoTags || [])); } catch {}
    for (const sv of services) {
      const ref = sv.image.includes(":") ? sv.image : sv.image + ":latest";
      sv.local = sv.hasBuild || local.has(ref);
    }
    res.json({valid:true, error:null, services});
  } catch(e){ res.json({valid:false, error:e.message, services:[]}); }
  finally { try { fs.rmSync(tmp, {recursive:true, force:true}); } catch {} }
});
app.get("/api/docker/compose/:name/info", auth, (req,res)=>{
  const dir = stackDir(req.params.name);
  if(!fs.existsSync(path.join(dir,"docker-compose.yml"))) return res.status(404).json({error:"Stack introuvable"});
  res.json({ dir });
});
app.post("/api/docker/compose/:name/up", auth, (req,res)=>{
  try {
    const dir = stackDir(req.params.name);
    if(!fs.existsSync(path.join(dir,"docker-compose.yml"))) return res.status(404).json({error:"Stack introuvable"});
    const jobId = runJob(composeUpCmd(dir, "up -d", retagPinnedImagesForDir(dir)));
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// "Arrêter" un projet — "docker compose stop" (garde les conteneurs, juste
// éteints, comme le bouton Arrêter d'un conteneur seul) plutôt que "down"
// (qui les supprime avec leur réseau) : bug réel signalé par un
// utilisateur — les conteneurs disparaissaient complètement de l'onglet
// Conteneurs après "Arrêter", donnant l'impression que quelque chose avait
// cassé, alors que "Démarrer" les recréait ensuite silencieusement.
app.post("/api/docker/compose/:name/stop", auth, (req,res)=>{
  try {
    const dir = stackDir(req.params.name);
    if(!fs.existsSync(path.join(dir,"docker-compose.yml"))) return res.status(404).json({error:"Stack introuvable"});
    const jobId = runJob(`cd ${sh(dir)} && ${composeCmd()} stop 2>&1`);
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Conservé pour un usage explicite futur (supprime conteneurs + réseau,
// sans toucher aux données ni à l'image) — plus utilisé par "Arrêter"
// depuis le fix ci-dessus.
app.post("/api/docker/compose/:name/down", auth, (req,res)=>{
  try {
    const dir = stackDir(req.params.name);
    if(!fs.existsSync(path.join(dir,"docker-compose.yml"))) return res.status(404).json({error:"Stack introuvable"});
    const jobId = runJob(`cd ${sh(dir)} && ${composeCmd()} down 2>&1`);
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});
async function stackHasRunningContainer(name) {
  if (!docker) return false;
  const cs = await docker.listContainers({all:true}).catch(()=>[]);
  // Compose met le nom du projet en minuscules dans son étiquette (dossier "Nautilyou" -> "nautilyou")
  return cs.some(c => String(c.Labels?.["com.docker.compose.project"] || "").toLowerCase() === String(name).toLowerCase() && c.State === "running");
}
// "Forcer l'arrêt" d'un projet — SIGKILL immédiat à tous ses conteneurs
// (docker compose stop/down envoient un SIGTERM avec délai de grâce).
app.post("/api/docker/compose/:name/kill", auth, (req,res)=>{
  try {
    const dir = stackDir(req.params.name);
    if(!fs.existsSync(path.join(dir,"docker-compose.yml"))) return res.status(404).json({error:"Stack introuvable"});
    const jobId = runJob(`cd ${sh(dir)} && ${composeCmd()} kill 2>&1`);
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/docker/compose/:name/restart", auth, (req,res)=>{
  try {
    const dir = stackDir(req.params.name);
    if(!fs.existsSync(path.join(dir,"docker-compose.yml"))) return res.status(404).json({error:"Stack introuvable"});
    const jobId = runJob(`cd ${sh(dir)} && ${composeCmd()} restart 2>&1`);
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/docker/compose/:name/recreate", auth, (req,res)=>{
  try {
    const dir = stackDir(req.params.name);
    if(!fs.existsSync(path.join(dir,"docker-compose.yml"))) return res.status(404).json({error:"Stack introuvable"});
    // "Recréer" doit aussi récupérer la dernière image du registre (sinon la
      // recréation réutilise l'image locale déjà présente). Les images
      // construites localement (build:) sont ignorées, un échec de pull réseau
      // ne bloque pas la recréation avec l'image déjà en place.
      const c = composeCmd();
      const pull = `{ ${c} pull --ignore-buildable || ${c} pull --ignore-pull-failures || true ; }`;
      const jobId = runJob(composeUpCmd(dir, "up -d --build --force-recreate", retagPinnedImagesForDir(dir)).replace(`cd ${sh(dir)} && `, `cd ${sh(dir)} && ${pull} && `));
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Suppression d'un projet — retire aussi les images devenues orphelines
// (même logique que la désinstallation d'une app du Magasin) et le
// raccourci associé s'il en existait un. Ne supprime JAMAIS les données du
// volume (demande explicite de l'utilisateur, suite à la découverte que la
// suppression générique d'un projet effaçait aussi son dossier de données
// bind-monté — ex: .../store-frigate/data/..., stocké au même endroit que
// le docker-compose.yml) : seuls les fichiers de config Compose du projet
// sont retirés, tout dossier de données reste en place, orphelin sur le
// disque. Pour supprimer aussi les données d'une app du Magasin, utiliser
// "Désinstaller" depuis le Magasin (choix explicite proposé là-bas).
app.delete("/api/docker/compose/:name", auth, async(req,res)=>{
  const name = req.params.name.replace(/[^a-zA-Z0-9_-]/g,"");
  const dir = stackDir(name);
  const composeFile = path.join(dir, "docker-compose.yml");
  if(!fs.existsSync(composeFile)) return res.status(404).json({error:"Stack introuvable"});
  try {
    const images = [...fs.readFileSync(composeFile, "utf8").matchAll(/^\s*image:\s*(\S+)\s*$/gm)].map(m => m[1]);
    const storeAppId = name.startsWith("store-") ? name.slice(6) : null;
    const configFiles = [composeFile, path.join(dir,".env"), path.join(dir,"credentials.json")].map(f=>sh(f)).join(" ");
    const jobId = runJob(`cd ${sh(dir)} && ${composeCmd()} down -v 2>&1 && rm -f ${configFiles}`, async (ok) => {
      // Callback fire-and-forget (pas de req/res ici, le job est déjà
      // répondu) : tout englobé dans un seul try/catch — une erreur
      // isolée (ex: écriture du fichier de raccourcis) ne doit jamais
      // remonter en rejection non gérée.
      try {
        if (!ok) return;
        if (storeAppId) saveAppShortcuts(loadAppShortcuts().filter(s => s.storeAppId !== storeAppId));
        // Projet créé ailleurs : oublie son emplacement ; raccourcis rattachés supprimés
        const locs = loadStackLocations();
        if (locs[name]) { delete locs[name]; saveStackLocations(locs); }
        saveAppShortcuts(loadAppShortcuts().filter(s => s.stackName !== name));
        if (!docker || !images.length) return;
        const remaining = await docker.listContainers({all:true});
        for (const image of images) {
          if (!remaining.some(c => c.Image === image)) await docker.getImage(image).remove({force:true}).catch(()=>{});
        }
      } catch (e) { console.error("Nettoyage post-suppression du projet échoué:", e.message); }
    });
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Édition du docker-compose.yml d'un projet — seulement autorisée à l'arrêt
// (demande explicite de l'utilisateur, onglet "Configuration" du détail
// projet) : modifier le fichier d'un projet en cours d'exécution le
// désynchroniserait de ce qui tourne réellement tant que "up -d" n'est pas
// relancé, ce qui prêterait à confusion dans l'UI.
app.put("/api/docker/compose/:name", auth, async(req,res)=>{
  const name = req.params.name.replace(/[^a-zA-Z0-9_-]/g,"");
  const { content, env } = req.body;
  if(!content || !content.trim()) return res.status(400).json({error:"Contenu docker-compose.yml requis"});
  try {
    const dir = stackDir(name);
    const file = path.join(dir, "docker-compose.yml");
    if(!fs.existsSync(file)) return res.status(404).json({error:"Stack introuvable"});
    if(await stackHasRunningContainer(name)) return res.status(409).json({error:"Arrêtez le projet avant de modifier sa configuration"});
    fs.writeFileSync(file, content);
    if (typeof env === "string") {
      // .env réécrit ; la ligne COMPOSE_PROJECT_NAME (projet hors dossier par défaut) est conservée
      const envFile = path.join(dir, ".env");
      let keep = "";
      try { keep = (fs.readFileSync(envFile,"utf8").match(/^COMPOSE_PROJECT_NAME=.*$/m) || [""])[0]; } catch {}
      const body = env.split("\n").filter(l => !/^COMPOSE_PROJECT_NAME=/.test(l)).join("\n").replace(/\n+$/,"");
      const full = [body, keep].filter(Boolean).join("\n");
      if (full) fs.writeFileSync(envFile, full + "\n", {mode:0o600}); else { try { fs.unlinkSync(envFile); } catch {} }
    }
    // Redémarre automatiquement avec la nouvelle config — le projet doit
    // être arrêté pour être modifiable (contrôle ci-dessus), donc sans ça
    // l'utilisateur se retrouvait avec des conteneurs recréés à l'ancienne
    // config puis restait arrêté, nécessitant un "Démarrer" manuel en plus
    // (retour utilisateur explicite).
    const jobId = runJob(composeUpCmd(dir, "up -d --force-recreate", retagPinnedImagesCmd(content)));
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Journal d'un projet — logs agrégés de tous ses services (pas seulement
// ceux du dernier démarrage) : plus utile au quotidien que le seul log de
// création, et disponible même après un redémarrage du backend (les jobs
// en mémoire ne survivent pas à un restart).
app.get("/api/docker/compose/:name/logs", auth, async(req,res)=>{
  try {
    const dir = stackDir(req.params.name);
    if(!fs.existsSync(path.join(dir,"docker-compose.yml"))) return res.status(404).json({error:"Stack introuvable"});
    const {stdout} = await execAsync(`cd ${sh(dir)} && ${composeCmd()} logs --no-color --tail 300 2>&1`);
    res.type("text/plain").send(stdout);
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  MAGASIN — catalogue d'apps converties depuis umbrel-apps (voir
//  scripts/umbrel-catalog/, outil de curation hors-ligne). Chaque entrée
//  installée devient une stack Docker Compose comme les autres, préfixée
//  "store-" pour ne pas entrer en collision avec les stacks créées à la
//  main dans l'app Docker.
// ══════════════════════════════════════════════════════════════════════════════
const STORE_CATALOG_FILE = path.join(__dirname, "store-catalog.json");
function loadStoreCatalog() {
  try { return JSON.parse(fs.readFileSync(STORE_CATALOG_FILE, "utf8")); }
  catch { return []; }
}
function storeDir(id) { return path.join(COMPOSE_DIR, `store-${id}`); }

// Les apps umbrel-apps portées par scripts/umbrel-catalog/ peuvent contenir
// des placeholders ${APP_SEED}/${APP_PASSWORD}/${APP_XXX_SECRET_KEY}... —
// simples secrets aléatoires générés par umbrelOS à l'installation, sans
// équivalent GravityOS (voir convert.js, AUTO_SECRET_VAR_RE). Le même
// catalogue étant partagé par toutes les installations GravityOS, on ne
// peut pas figer une valeur dans store-catalog.json : elle est générée ici,
// à l'installation, une fois par app installée — puis écrite dans un
// fichier ".env" à côté du compose plutôt que réécrite en dur dans le YAML :
// Docker Compose charge automatiquement le ".env" du dossier du projet et
// résout lui-même les ${APP_XXX} restés dans le compose (mécanisme natif,
// pas de remplacement de texte fait à la main ici).
function generateSecrets(secretVars) {
  const generated = {};
  for (const name of secretVars || []) generated[name] = crypto.randomBytes(24).toString("hex");
  return generated;
}
function writeEnvFile(dir, values) {
  const lines = Object.entries(values).map(([k, v]) => `${k}=${v}`);
  if (lines.length) fs.writeFileSync(path.join(dir, ".env"), lines.join("\n") + "\n");
}

// Préfixe figé dans composeYaml par convert.js (voir remapPaths) au moment de
// la conversion du catalogue umbrel-apps — sert à repérer/remplacer les
// bind-mounts de données persistantes, quel que soit le dossier réellement
// choisi à l'installation (catalogue partagé par toutes les installations,
// donc ce préfixe ne peut pas être changé rétroactivement dans le catalogue
// lui-même). Le dossier proposé par défaut au wizard, lui, est
// storeDir(id) — même dossier que le docker-compose.yml (demande explicite
// de l'utilisateur : un seul dossier par app sous Volume 1, pas un dossier
// "AppData" séparé et surtout pas /srv/docker/compose, invisible depuis
// l'app Fichiers).
function catalogAppDataPrefix(id) { return `/srv/volumes/volume1/AppData/${id}`; }
function appUsesPersistentData(app_) { return app_.composeYaml.includes(catalogAppDataPrefix(app_.id)); }

// Dossier multimédia : les apps de la catégorie "media" (Plex, Jellyfin, Emby…) montent par défaut le dossier
// Téléchargements du volume 1 pour lire les films/séries/musiques. L'assistant permet de le remplacer par
// n'importe quel dossier d'un volume (champ "mediaDir"). Le dossier choisi n'est jamais supprimé à la désinstallation.
const CATALOG_MEDIA_PREFIX = "/srv/volumes/volume1/Téléchargements";
// Accélération matérielle (transcodage vidéo) : les apps qui déclarent "gpuAccel": true (Jellyfin…) reçoivent le GPU du NAS
// (/dev/dri : Intel Quick Sync / VAAPI, AMD) à l'installation, uniquement s'il existe — sans GPU, Docker refuserait de démarrer le
// conteneur. Les images LinuxServer ajoutent elles-mêmes l'utilisateur de l'app au groupe propriétaire du périphérique.
function withGpuDevices(composeYaml, hasDri = fs.existsSync("/dev/dri")) {
  if (!hasDri || composeYaml.includes("/dev/dri")) return composeYaml;
  return composeYaml.replace(/^( {4})image:.*\n/m, (line, indent) => `${line}${indent}devices:\n${indent}  - /dev/dri:/dev/dri\n`);
}
// Les téléchargeurs (JDownloader…) déclarent "downloadFolder": true : même champ, mais libellé "Dossier de téléchargement".
function appHasMediaFolder(app_) { return (app_.category === "media" || app_.downloadFolder === true) && app_.composeYaml.includes(`- ${CATALOG_MEDIA_PREFIX}:`); }

// ── Applications "natives" du Magasin (installées sur le système, hors Docker) ──
// Le catalogue umbrel ne contient que des apps Docker. Certaines apps (ex. AMP
// de CubeCoders, gestionnaire de serveurs de jeux) s'installent directement
// sur l'hôte : on les déclare ici, avec leur détection (déjà installée ?),
// leur installation/désinstallation, et un raccourci vers leur interface web.
const NATIVE_STATE_FILE = `${CFG}/native-apps.json`;
const NATIVE_CRED_DIR = `${CFG}/native-credentials`;
function loadNativeState(){ try{ return JSON.parse(fs.readFileSync(NATIVE_STATE_FILE,"utf8")); } catch { return {}; } }
function saveNativeState(st){ fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(NATIVE_STATE_FILE, JSON.stringify(st,null,2)); }
function cmdExists(c){ try { execSync(`command -v ${c}`, {shell:"/bin/bash", stdio:"ignore"}); return true; } catch { return false; } }
const AMP_ICON = "data:image/svg+xml;utf8," + encodeURIComponent(
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="#f97316"/><path d="M16 40l6-16h4l3 9 3-9h4l6 16h-4l-4-10-3 10h-4l-3-10-4 10z" fill="#fff"/><rect x="14" y="44" width="36" height="4" rx="2" fill="#fff" opacity=".85"/></svg>`
);
const NATIVE_APPS = [{
  id: "amp",
  name: "AMP",
  tagline: "Gestionnaire de serveurs de jeux (CubeCoders)",
  description:
    "AMP (Application Management Panel) de CubeCoders crée et gère des serveurs de jeux (Minecraft, Valheim, ARK, Palworld...) depuis une interface web.\n\n" +
    "**Installation directe sur GravityOS** (hors Docker). GravityOS lance l'installateur officiel CubeCoders, qui installe AMP et son instance de gestion sur le port 8080.\n\n" +
    "**Après l'installation** : ouvrez l'interface AMP, connectez-vous avec l'identifiant `admin` et le mot de passe généré par GravityOS (affiché ici), puis saisissez votre clé de licence AMP dans l'interface. Vous pouvez changer le mot de passe depuis AMP.\n\n" +
    "**Remarque** : l'installation met aussi à jour les paquets du système et peut prendre plusieurs minutes. AMP est un logiciel commercial (licence CubeCoders requise).",
  category: "developer",
  version: "",
  developer: "CubeCoders",
  website: "https://cubecoders.com/AMP",
  repo: "",
  icon: AMP_ICON,
  gallery: [],
  hostPorts: [8080],
  usesHostNetwork: false,
  needsReview: [],
  hasUserFacingPassword: true,
  hasPersistentData: false,
  native: true,
  isInstalled() {
    return cmdExists("ampinstmgr") || fs.existsSync("/opt/cubecoders/amp/ampinstmgr") ||
      (() => { try { execSync("getent passwd amp", {stdio:"ignore"}); return true; } catch { return false; } })();
  },
  installScript(password) {
    return `echo "=== Installation d'AMP (CubeCoders) — installateur officiel getamp.sh ==="
export USE_ANSWERS=1 ANSWER_AMPUSER=admin ANSWER_AMPPASS=${sh(password)} ANSWER_HTTPS=n ANSWER_INSTALLJAVA=y ANSWER_INSTALL32BITLIBS=n ANSWER_INSTALLPODMAN=n ANSWER_INSTALLDOCKER=n ANSWER_REINSTALLDOCKER=n SKIPLOCALECHECK=1 AMP_ADS_PORT=8080
curl -fsSL https://getamp.sh -o /tmp/getamp.sh || { echo "Téléchargement de l'installateur impossible (connexion Internet ?)"; exit 1; }
bash /tmp/getamp.sh; rc=$?
rm -f /tmp/getamp.sh
# L'installateur démarre l'instance principale depuis ce processus : elle hériterait du /tmp privé
# du service GravityOS (PrivateTmp), supprimé au prochain redémarrage de la WebUI, et plus aucun
# serveur de jeu ne démarrerait. On la relance donc par son propre service systemd.
if [ $rc -eq 0 ]; then systemctl restart ampinstmgr 2>/dev/null || true; fi
exit $rc`;
  },
  // Une mise à jour est-elle disponible ? Même information que la page « Updates » de
  // l'interface AMP (API Core/GetUpdateInfo, avec le mot de passe généré à l'installation) ;
  // si l'API ne répond pas (mot de passe changé dans AMP, service arrêté), repli sur le
  // paquet apt ampinstmgr. `available: null` = on ne sait pas.
  async checkUpdate() {
    const out = { available: null, latest: null, source: null };
    try {
      const cred = JSON.parse(fs.readFileSync(nativeCredFile("amp"), "utf8"));
      const call = async (endpoint, body) => {
        const r = await fetch(`http://127.0.0.1:${nativeAppPort(this)}/API/${endpoint}`, {
          method: "POST", headers: { "Content-Type": "application/json", Accept: "application/json" },
          body: JSON.stringify(body), signal: AbortSignal.timeout(6000),
        });
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      };
      const login = await call("Core/Login", { username: cred.username, password: cred.password, token: "", rememberMe: false });
      if (login?.success && login.sessionID) {
        const info = await call("Core/GetUpdateInfo", { SESSIONID: login.sessionID });
        if (typeof info?.UpdateAvailable === "boolean") {
          out.available = info.UpdateAvailable;
          if (info.Version) out.latest = String(info.Version) + (info.Build ? " - " + info.Build : "");
          out.source = "amp";
          return out;
        }
      }
    } catch {}
    try {
      const { stdout } = await execAsync("LC_ALL=C apt list --upgradable 2>/dev/null | grep '^ampinstmgr/'");
      if (stdout.trim()) { out.available = true; out.source = "apt"; }
    } catch {}
    return out;
  },
  // Ce que l'interface AMP demande de faire en ligne de commande : mettre à jour le paquet
  // ampinstmgr (dépôt apt CubeCoders) puis `ampinstmgr upgradeall`, qui doit tourner sous
  // l'utilisateur « amp » (jamais root).
  updateScript() {
    return `echo "=== Mise à jour d'AMP (CubeCoders) ==="
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq || echo "(apt-get update a échoué : poursuite avec les paquets connus)"
apt-get install -y --only-upgrade ampinstmgr || { echo "Mise à jour du paquet ampinstmgr impossible"; exit 1; }
echo "--- Mise à jour des instances AMP (les serveurs de jeux sont redémarrés) ---"
runuser -l amp -c "ampinstmgr upgradeall"; rc=$?
# Les instances relancées par « upgradeall » héritent du /tmp privé de la WebUI (PrivateTmp) : on les
# remet sous leur service systemd, sinon les serveurs de jeu ne démarrent plus après un redémarrage de la WebUI.
echo "--- Relance d'AMP par son service ---"
systemctl restart ampinstmgr 2>/dev/null || true
echo "=== Mise à jour d'AMP terminée (code $rc) ==="
exit $rc`;
  },
  uninstallScript(deleteData) {
    return `echo "=== Désinstallation d'AMP ==="
systemctl stop ampinstmgr 2>/dev/null
systemctl disable ampinstmgr 2>/dev/null
DEBIAN_FRONTEND=noninteractive apt-get purge -y ampinstmgr
rm -f /etc/apt/sources.list.d/cubecoders*.list /etc/apt/sources.list.d/cubecoders*.sources
${deleteData ? "pkill -u amp 2>/dev/null; userdel -r amp 2>/dev/null; echo 'Données AMP supprimées'" : "echo 'Données conservées dans /home/amp (serveurs de jeux)'"}
echo "=== AMP désinstallé ✓ ==="`;
  },
}];
function nativeAppPort(def){ return loadNativeState()[def.id]?.port || def.hostPorts[0]; }
async function ensureNativeShortcut(def) {
  const st = loadNativeState();
  const list = loadAppShortcuts();
  if (!list.some(s => s.storeAppId === def.id)) {
    const ip = await nasIp();
    list.push({ id: crypto.randomBytes(6).toString("hex"), name: def.name, url: `http://${ip}:${nativeAppPort(def)}`, icon: def.icon, storeAppId: def.id });
    saveAppShortcuts(list);
  }
  st[def.id] = { ...(st[def.id]||{}), shortcut:true };
  saveNativeState(st);
}
// Apps natives déjà présentes sur le NAS (installées à la main) : raccourci
// créé une seule fois — pas recréé si l'utilisateur l'a ensuite supprimé.
async function syncNativeShortcuts() {
  const st = loadNativeState();
  for (const def of NATIVE_APPS) {
    if (def.isInstalled() && !st[def.id]?.shortcut) await ensureNativeShortcut(def).catch(()=>{});
  }
}
// Une instance AMP lancée depuis un job de la WebUI (installateur, « ampinstmgr upgradeall ») hérite
// du /tmp privé du service (PrivateTmp=yes) : ce dossier est supprimé quand la WebUI redémarre, et plus
// aucun jeu ne démarre (« Could not find file '/tmp/… »). Détecte une instance AMP dans un autre espace
// de montage dont le /tmp est inutilisable et la relance par son service systemd (les serveurs de jeu
// redémarrent). Ne touche à rien si tout est sain.
async function healAmpTmpNamespace() {
  try {
    const amp = NATIVE_APPS.find(a => a.id === "amp");
    if (!amp || !amp.isInstalled()) return false;
    const { stdout } = await execAsync("pgrep -u amp -f AMP_Linux_x86_64").catch(() => ({ stdout: "" }));
    const pids = stdout.split("\n").map(x => x.trim()).filter(x => /^\d+$/.test(x));
    if (!pids.length) return false;
    const mine = fs.readlinkSync("/proc/1/ns/mnt");
    const stale = [];
    for (const pid of pids) {
      let ns;
      try { ns = fs.readlinkSync(`/proc/${pid}/ns/mnt`); } catch { continue; }
      if (ns === mine) continue;
      const ok = await execAsync(`nsenter -t ${pid} -m sh -c 'f=$(mktemp -p /tmp) && rm -f "$f"'`).then(() => true, () => false);
      if (!ok) stale.push(pid);
    }
    if (!stale.length) return false;
    console.log(`AMP : instance (pid ${stale.join(", ")}) dans un /tmp inutilisable, hérité de la WebUI — relance du service ampinstmgr`);
    await execAsync("systemctl restart ampinstmgr");
    // si l'ancien processus ne s'est pas arrêté de lui-même, on l'arrête puis on relance une seconde fois
    await new Promise(r => setTimeout(r, 5000));
    const still = stale.filter(pid => fs.existsSync(`/proc/${pid}`));
    if (still.length) {
      for (const pid of still) { try { process.kill(Number(pid), "SIGTERM"); } catch {} }
      await new Promise(r => setTimeout(r, 5000));
      await execAsync("systemctl restart ampinstmgr").catch(() => {});
    }
    return true;
  } catch (e) { console.error("Contrôle du /tmp d'AMP :", e.message); return false; }
}
function nativeCredFile(id){ return path.join(NATIVE_CRED_DIR, `${id}.json`); }

// ── Mises à jour des applications du Magasin (Docker) ──────────────────────────
// Deux cas, sans rien télécharger pour vérifier :
//  • image "flottante" (ex. "plex:latest") : on compare l'empreinte (Docker-Content-Digest) du tag sur le registre à
//    celles de l'image réellement utilisée par le conteneur (pas celle du tag local : une tâche planifiée peut avoir
//    déjà téléchargé la nouvelle image sans recréer le conteneur) ;
//  • image figée par empreinte ("repo:0.17.2@sha256:…", cas de la quasi-totalité du catalogue issu d'Umbrel) : le tag
//    ne bouge jamais, on cherche donc sur le registre une version plus récente au même format (même préfixe et même
//    suffixe, même nombre de chiffres : "0.17.2" → "0.17.3", jamais "0.18.0-rc1"). Une version majeure plus haute est
//    signalée "major" : l'interface demande une confirmation. L'application réécrit alors le tag et l'empreinte dans le
//    docker-compose.yml de l'app (sauvegarde restaurée si la mise à jour échoue), puis "compose pull" et "up -d".
// Les données (bind-mounts) ne sont jamais touchées.
function parseImageRef(ref) {
  const clean = String(ref).trim().replace(/^["']|["']$/g, "");
  const pinned = clean.includes("@sha256:");
  const digest = pinned ? clean.split("@")[1] : null;
  const noDigest = clean.split("@")[0];
  const slash = noDigest.lastIndexOf("/");
  const colon = noDigest.lastIndexOf(":");
  const hasTag = colon > slash;
  const tag = hasTag ? noDigest.slice(colon + 1) : "latest";
  const name = hasTag ? noDigest.slice(0, colon) : noDigest;
  const parts = name.split("/");
  let registry = "docker.io";
  if (parts.length > 1 && (parts[0].includes(".") || parts[0].includes(":") || parts[0] === "localhost")) registry = parts.shift();
  let repo = parts.join("/");
  if (registry === "docker.io" && !repo.includes("/")) repo = `library/${repo}`;
  // lscr.io (LinuxServer) est un simple alias de ghcr.io/linuxserver : mêmes empreintes, sans redirection à suivre
  const apiHost = registry === "docker.io" ? "registry-1.docker.io" : registry === "lscr.io" ? "ghcr.io" : registry;
  return { pinned, digest, tag, repo, registry, apiHost, localName: name };
}
const MANIFEST_ACCEPT = [
  "application/vnd.oci.image.index.v1+json",
  "application/vnd.docker.distribution.manifest.list.v2+json",
  "application/vnd.oci.image.manifest.v1+json",
  "application/vnd.docker.distribution.manifest.v2+json",
].join(", ");
// Requête vers l'API d'un registre, avec le jeton "Bearer" anonyme demandé par le registre si besoin
async function registryRequest(p, urlPath, init = {}) {
  const url = urlPath.startsWith("http") ? urlPath : `https://${p.apiHost}${urlPath}`;
  const call = (token) => fetch(url, { ...init, headers: { "User-Agent": "GravityOS", ...(init.headers || {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) }, signal: AbortSignal.timeout(10000) });
  let r = await call();
  if (r.status === 401) {
    const ch = r.headers.get("www-authenticate") || "";
    const realm = ch.match(/realm="([^"]+)"/)?.[1];
    if (!realm) throw new Error("authentification du registre non reconnue");
    const service = ch.match(/service="([^"]+)"/)?.[1];
    const scope = ch.match(/scope="([^"]+)"/)?.[1] || `repository:${p.repo}:pull`;
    const q = new URLSearchParams({ scope, ...(service ? { service } : {}) });
    const tr = await fetch(`${realm}?${q}`, { headers: { "User-Agent": "GravityOS" }, signal: AbortSignal.timeout(10000) });
    if (!tr.ok) throw new Error(`jeton refusé par ${p.registry} (${tr.status})`);
    const tj = await tr.json();
    r = await call(tj.token || tj.access_token);
  }
  return r;
}
async function registryDigest(p) {
  const r = await registryRequest(p, `/v2/${p.repo}/manifests/${p.tag}`, { method: "HEAD", headers: { Accept: MANIFEST_ACCEPT } });
  if (!r.ok) throw new Error(`${p.registry} a répondu ${r.status}`);
  const d = r.headers.get("docker-content-digest");
  if (!d) throw new Error("empreinte absente de la réponse du registre");
  return d;
}
// Liste des versions d'un dépôt. Docker Hub rend les tags par ordre alphabétique (spec OCI) : on ne lit alors que la
// tranche qui commence par le préfixe des versions ("", "v", "release-"… suivi d'un chiffre), de "last" jusqu'au premier
// tag qui la dépasse. D'autres registres (ghcr.io) ne trient pas et peuvent en compter des dizaines de milliers
// (ex. "dev-<hash>" de Frigate) : on n'y lit que 3 pages et la liste est alors marquée incomplète (complete: false).
async function registryTags(p, versionPrefix = "") {
  const tags = [];
  const upper = versionPrefix + "9￿";
  const last = versionPrefix ? versionPrefix.slice(0, -1) : "";
  let next = `/v2/${p.repo}/tags/list?n=1000${last ? "&last=" + encodeURIComponent(last) : ""}`;
  let sorted = true, complete = false;
  for (let page = 0; next && page < 15; page++) {
    const r = await registryRequest(p, next);
    if (!r.ok) throw new Error(`${p.registry} a répondu ${r.status} (liste des versions)`);
    const got = (await r.json()).tags || [];
    if (tags.length && got.length && tags[tags.length - 1] > got[0]) sorted = false;
    for (let i = 1; i < got.length && sorted; i++) if (got[i - 1] > got[i]) sorted = false;
    tags.push(...got);
    next = r.headers.get("link")?.match(/<([^>]+)>;\s*rel="next"/)?.[1] || null;
    if (!next || !got.length) { complete = true; break; }
    if (sorted && got[got.length - 1] > upper) { complete = true; break; }
    if (!sorted && page >= 2) break;
  }
  return { tags, complete };
}
// Plus récentes releases GitHub du dépôt de l'app (la catégorie "repo" du catalogue) : leurs tags, avec et sans "v"
async function githubReleaseTags(repoUrl) {
  const m = String(repoUrl || "").match(/github\.com\/([^/\s]+\/[^/\s#?]+)/i);
  if (!m) throw new Error("dépôt GitHub inconnu");
  const r = await fetch(`https://api.github.com/repos/${m[1].replace(/\.git$/, "")}/releases?per_page=30`, { headers: { "User-Agent": "GravityOS", Accept: "application/vnd.github+json" }, signal: AbortSignal.timeout(10000) });
  if (!r.ok) throw new Error(`GitHub a répondu ${r.status}`);
  return (await r.json()).filter((x) => !x.draft && !x.prerelease).flatMap((x) => [x.tag_name, String(x.tag_name).replace(/^v/i, "")]);
}
// "v1.2.3-alpine" → { prefix: "v", nums: [1,2,3], suffix: "-alpine" } ; null si le tag ne contient pas de version
function parseVersionTag(tag) {
  const m = String(tag).match(/^(.*?)(\d+(?:\.\d+)+)(.*)$/);
  return m ? { prefix: m[1], nums: m[2].split(".").map(Number), suffix: m[3] } : null;
}
function cmpVersionNums(a, b) {
  for (let i = 0; i < Math.max(a.length, b.length); i++) { const d = (a[i] || 0) - (b[i] || 0); if (d) return d; }
  return 0;
}
// Plus haute version strictement supérieure au tag courant, au même format (pas de rc/beta : leur suffixe diffère)
function newerTags(current, tags) {
  const cur = parseVersionTag(current);
  if (!cur) return [];
  const found = new Map();
  for (const t of tags) {
    const v = parseVersionTag(t);
    if (!v || v.prefix !== cur.prefix || v.suffix !== cur.suffix || v.nums.length !== cur.nums.length) continue;
    if (cmpVersionNums(v.nums, cur.nums) <= 0) continue;
    // Un tag daté (ex. "2021.12.16" chez LinuxServer) n'est pas une version plus récente que "10.11.11" : on ne
    // compare jamais une version calendaire (premier nombre = année) à une version classique.
    if ((v.nums[0] >= 1900) !== (cur.nums[0] >= 1900)) continue;
    // "majeure" = le premier chiffre augmente ; en 0.x (ex. Frigate 0.17 → 0.18) c'est le deuxième qui casse la compatibilité
    found.set(t, { tag: t, nums: v.nums, major: v.nums[0] > cur.nums[0] || (cur.nums[0] === 0 && (v.nums[1] || 0) > (cur.nums[1] || 0)) });
  }
  return [...found.values()].sort((a, b) => cmpVersionNums(b.nums, a.nums)).map(({ tag, major }) => ({ tag, major }));
}
function newerTag(current, tags) { return newerTags(current, tags)[0] || null; }
// Empreintes de l'image locale pour ce dépôt (une image multi-architecture n'en a qu'une : celle de l'index)
async function localDigests(imageRef, p) {
  if (!docker) throw new Error("Docker indisponible");
  const info = await docker.getImage(imageRef).inspect();
  return (info.RepoDigests || []).filter((d) => d.startsWith(p.localName + "@")).map((d) => d.split("@")[1]);
}
function composeImageRefs(composeYaml) {
  return [...new Set([...composeYaml.matchAll(/^\s*image:\s*(\S+)/gm)].map((m) => m[1].replace(/^["']|["']$/g, "")))];
}
// runningImageId : image réellement utilisée par le conteneur de cette ligne du compose (sinon, image du tag local)
async function checkImageUpdate(ref, runningImageId, repoUrl) {
  const p = parseImageRef(ref);
  if (p.pinned) {
    try {
      const cur = parseVersionTag(p.tag);
      if (cur) {
        let n = null, complete = false, regError = null;
        try { const t = await registryTags(p, cur.prefix); complete = t.complete; n = newerTag(p.tag, t.tags); } catch (e) { regError = e; }
        // Liste du registre absente ou partielle (ghcr.io) : on s'appuie sur les releases GitHub, mais seules les versions
        // dont le tag d'image existe vraiment sur le registre sont proposées
        if (!n && !complete) {
          try {
            for (const c of newerTags(p.tag, await githubReleaseTags(repoUrl)).slice(0, 5)) {
              if (await registryDigest({ ...p, tag: c.tag }).then(() => true, () => false)) { n = c; break; }
            }
            complete = true;
          } catch (e) { if (regError) throw regError; throw e; }
        }
        return n ? { ref, state: "update", from: p.tag, to: n.tag, major: n.major } : { ref, state: "current" };
      }
      // tag sans numéro de version (ex. "stable") figé par empreinte : le tag a-t-il bougé sur le registre ?
      const remote = await registryDigest(p);
      return remote === p.digest ? { ref, state: "current" } : { ref, state: "update", from: p.tag, to: p.tag, major: false };
    } catch (e) { return { ref, state: "pinned", error: e.message }; }
  }
  try {
    const [remote, local] = await Promise.all([registryDigest(p), localDigests(runningImageId || ref, p)]);
    if (!local.length) return { ref, state: "unknown", error: "image locale sans empreinte (construite localement ?)" };
    return { ref, state: local.includes(remote) ? "current" : "update" };
  } catch (e) { return { ref, state: "unknown", error: e.message }; }
}
const storeUpdating = new Set();
let storeUpdatesCache = { at: 0, apps: null };
async function computeStoreAppUpdates() {
  const catalog = loadStoreCatalog();
  const out = [];
  for (const app_ of catalog) {
    let yml;
    try { yml = fs.readFileSync(path.join(storeDir(app_.id), "docker-compose.yml"), "utf8"); } catch { continue; }
    const running = new Map();
    try {
      for (const c of await docker.listContainers({ all: true, filters: { label: [`com.docker.compose.project=store-${app_.id}`] } })) running.set(c.Image, c.ImageID);
    } catch {}
    const images = await Promise.all(composeImageRefs(yml).map((ref) => checkImageUpdate(ref, running.get(ref), app_.repo)));
    const upd = images.find((i) => i.state === "update");
    const status = upd ? "update" : images.some((i) => i.state === "pinned") ? "pinned" : images.some((i) => i.state === "unknown") ? "unknown" : "current";
    out.push({
      id: app_.id, name: app_.name, icon: app_.icon, status, images,
      from: upd?.from, to: upd?.to, major: images.some((i) => i.state === "update" && i.major),
      error: images.find((i) => i.error)?.error,
    });
  }
  return out;
}
async function getStoreAppUpdatesCached(force) {
  if (force || !storeUpdatesCache.apps || Date.now() - storeUpdatesCache.at > 10 * 60 * 1000) {
    storeUpdatesCache = { at: Date.now(), apps: await computeStoreAppUpdates() };
  }
  return storeUpdatesCache;
}
app.get("/api/store/updates", auth, async (req, res) => {
  try {
    const cache = await getStoreAppUpdatesCached(req.query.refresh === "1");
    res.json({ checkedAt: cache.at, apps: cache.apps.map((a) => ({ ...a, updating: storeUpdating.has(a.id) })) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});
// Prépare la mise à jour d'une app : nouveau docker-compose.yml (tags + empreintes) calculé, rien n'est encore écrit
async function prepareStoreAppUpdate(id, allowMajor) {
  const dir = storeDir(id);
  const file = path.join(dir, "docker-compose.yml");
  const original = fs.readFileSync(file, "utf8");
  let yml = original;
  const lines = [], blocked = [];
  const repoUrl = loadStoreCatalog().find((a) => a.id === id)?.repo;
  for (const ref of composeImageRefs(original)) {
    const r = await checkImageUpdate(ref, undefined, repoUrl);
    if (r.state !== "update") continue;
    const p = parseImageRef(ref);
    if (r.major && !allowMajor) { blocked.push(`${p.localName} ${r.from} → ${r.to}`); continue; }
    if (p.pinned) {
      const digest = await registryDigest({ ...p, tag: r.to });
      yml = yml.split(ref).join(`${p.localName}:${r.to}@${digest}`);
      lines.push(r.from === r.to ? `${p.localName}:${r.to} : nouvelle image` : `${p.localName} : ${r.from} → ${r.to}`);
    } else lines.push(`${p.localName}:${p.tag} : nouvelle image`);
  }
  return { id, dir, file, original, yml, lines, blocked };
}
function storeUpdateCommand(prep) {
  const retag = retagPinnedImagesCmd(prep.yml);
  return `{ cd ${sh(prep.dir)} && ${composeCmd()} pull && ${composeCmd()} up -d${retag ? " && " + retag : ""} ; } 2>&1`;
}
function storeUpdateDone(prep, ok) {
  storeUpdating.delete(prep.id);
  if (!ok && prep.yml !== prep.original) { try { fs.writeFileSync(prep.file, prep.original); } catch {} }
  if (ok && storeUpdatesCache.apps) {
    storeUpdatesCache.apps = storeUpdatesCache.apps.map((a) => a.id === prep.id
      ? { ...a, status: a.status === "update" ? "current" : a.status, from: undefined, to: undefined, major: false, images: a.images.map((i) => i.state === "update" ? { ref: i.ref, state: "current" } : i) }
      : a);
  }
}
function runShell(cmd) {
  return new Promise((resolve) => exec(cmd, { shell: "/bin/bash", maxBuffer: 20 * 1024 * 1024, timeout: 30 * 60 * 1000 }, (err, stdout, stderr) => resolve({ ok: !err, log: String(stdout || "") + String(stderr || "") })));
}
async function startStoreAppUpdate(id, req, res) {
  try {
    if (!loadStoreCatalog().some((a) => a.id === id) || !fs.existsSync(path.join(storeDir(id), "docker-compose.yml"))) return res.status(404).json({ error: "Application non installée" });
    if (storeUpdating.has(id)) return res.status(409).json({ error: "Une mise à jour de cette application est déjà en cours" });
    storeUpdating.add(id);
    let prep;
    try {
      prep = await prepareStoreAppUpdate(id, req.body?.allowMajor === true);
      if (prep.blocked.length) { storeUpdating.delete(id); return res.status(409).json({ error: `Montée de version majeure à confirmer : ${prep.blocked.join(", ")}`, major: true }); }
      if (prep.yml !== prep.original) fs.writeFileSync(prep.file, prep.yml);
    } catch (e) { storeUpdating.delete(id); throw e; }
    const jobId = runJob(storeUpdateCommand(prep), (ok) => storeUpdateDone(prep, ok));
    res.json({ ok: true, jobId });
  } catch (e) { res.status(500).json({ error: e.message }); }
}
// Tâche planifiée "Mise à jour automatique (applications du Magasin)" : les montées de version majeure restent manuelles
async function autoUpdateStoreApps() {
  const lines = [];
  let allOk = true;
  const todo = (await computeStoreAppUpdates()).filter((a) => a.status === "update" && !storeUpdating.has(a.id));
  if (!todo.length) return { ok: true, log: "Toutes les applications du Magasin sont à jour." };
  for (const a of todo) {
    storeUpdating.add(a.id);
    let prep;
    try {
      prep = await prepareStoreAppUpdate(a.id, false);
      for (const b of prep.blocked) lines.push(`${a.name} : ${b} — version majeure ignorée, à faire à la main (Paramètres > Mises à jour)`);
      if (!prep.lines.length) { storeUpdating.delete(a.id); continue; }
      if (prep.yml !== prep.original) fs.writeFileSync(prep.file, prep.yml);
      const r = await runShell(storeUpdateCommand(prep));
      storeUpdateDone(prep, r.ok);
      lines.push(`${a.name} : ${r.ok ? "mise à jour faite (" + prep.lines.join(" ; ") + ")" : "ÉCHEC\n" + r.log.trim().split("\n").slice(-6).join("\n")}`);
      if (!r.ok) allOk = false;
    } catch (e) {
      storeUpdating.delete(a.id);
      if (prep) storeUpdateDone(prep, false);
      lines.push(`${a.name} : échec (${e.message})`);
      allOk = false;
    }
  }
  return { ok: allOk, log: lines.join("\n") };
}

app.get("/api/store/apps", auth, async (req,res)=>{
  try {
    await syncNativeShortcuts();
    const catalog = loadStoreCatalog();
    const list = catalog.map(app => ({
      ...app,
      composeYaml: undefined, // pas besoin côté liste, alourdit la réponse
      seedFiles: undefined,
      installed: fs.existsSync(path.join(storeDir(app.id), "docker-compose.yml")),
      hasPersistentData: appUsesPersistentData(app),
      hasMediaFolder: appHasMediaFolder(app),
    }));
    const natives = NATIVE_APPS.map(({ isInstalled, installScript, uninstallScript, updateScript, checkUpdate, ...def }) => ({
      ...def, hostPorts: [nativeAppPort(def)], installed: isInstalled(), supportsUpdate: typeof updateScript === "function",
    }));
    res.json([...natives, ...list]);
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.post("/api/store/apps/:id/install", auth, async(req,res)=>{
  const id = req.params.id.replace(/[^a-zA-Z0-9_-]/g,"");
  const nat = NATIVE_APPS.find(a => a.id === id);
  if (nat) {
    if (nat.isInstalled()) return res.status(409).json({error:`${nat.name} est déjà installé sur ce système`});
    const password = crypto.randomBytes(10).toString("hex");
    fs.mkdirSync(NATIVE_CRED_DIR, {recursive:true, mode:0o700});
    fs.writeFileSync(nativeCredFile(id), JSON.stringify({ username:"admin", password }), {mode:0o600});
    const createShortcut = req.body?.createShortcut !== false;
    const jobId = runJob(nat.installScript(password), async (ok, log) => {
      try {
        if (!ok) { try { fs.unlinkSync(nativeCredFile(id)); } catch {} return; }
        // Le port réel peut différer de 8080 si celui-ci était pris (l'installateur le signale)
        const m = String(log).match(/will use port (\d+) instead/);
        const st = loadNativeState();
        st[id] = { ...(st[id]||{}), port: m ? Number(m[1]) : nat.hostPorts[0] };
        saveNativeState(st);
        if (createShortcut) await ensureNativeShortcut(nat);
      } catch (e) { console.error(`Finalisation de ${id} échouée:`, e.message); }
    });
    return res.json({ok:true, jobId});
  }
  const app_ = loadStoreCatalog().find(a => a.id === id);
  if (!app_) return res.status(404).json({error:"Application introuvable dans le catalogue"});
  // Case "Créer un raccourci" cochée par défaut (demande explicite de
  // l'utilisateur — la case reste décochable pour ne pas en créer).
  const createShortcut = req.body?.createShortcut !== false;
  // Dossier de données alternatif choisi dans le wizard (ex: un autre volume
  // que volume1) — doit rester sous /srv/volumes/ pour éviter d'écrire n'importe
  // où sur le système via ce champ. Par défaut : même dossier que le
  // docker-compose.yml (storeDir), pas un "AppData" séparé.
  const dir = storeDir(id);
  let dataDir = dir;
  if (req.body?.dataDir && typeof req.body.dataDir === "string") {
    const candidate = path.normalize(req.body.dataDir);
    if (candidate.startsWith("/srv/volumes/")) dataDir = candidate;
  }
  // Dossier multimédia choisi dans le wizard : doit être un dossier existant sous /srv/volumes/, sans caractère
  // qui casserait la ligne de volume du compose (":", guillemets, "#", retour à la ligne).
  let mediaDir = null;
  if (req.body?.mediaDir !== undefined && req.body.mediaDir !== null && appHasMediaFolder(app_)) {
    const candidate = typeof req.body.mediaDir === "string" ? path.normalize(req.body.mediaDir).replace(/\/+$/, "") : "";
    let isDir = false;
    try { isDir = fs.statSync(candidate).isDirectory(); } catch {}
    if (!candidate.startsWith("/srv/volumes/") || /[:"'#\\\r\n\0]/.test(candidate) || !isDir) return res.status(400).json({error:"Dossier multimédia invalide : choisissez un dossier existant d'un volume du NAS"});
    mediaDir = candidate;
  }
  try {
    fs.mkdirSync(dir, {recursive:true});
    // Le dossier multimédia est remplacé AVANT le dossier de données (le second pourrait se trouver sous le premier).
    let composeYaml = app_.composeYaml;
    if (mediaDir) composeYaml = composeYaml.split(CATALOG_MEDIA_PREFIX).join(mediaDir);
    composeYaml = composeYaml.split(catalogAppDataPrefix(id)).join(dataDir);
    if (app_.gpuAccel) composeYaml = withGpuDevices(composeYaml);
    fs.writeFileSync(path.join(dir, "docker-compose.yml"), composeYaml);
    // Beaucoup d'apps du catalogue (héritées d'umbrel-apps) font tourner un
    // service avec "user: 1000:1000" sur un volume bind-mount sous
    // AppData/<id>/... (convention umbrelOS) — si ce sous-dossier précis
    // n'existe pas encore, Docker le crée lui-même en root au moment du
    // bind-mount (peu importe le propriétaire d'un dossier parent déjà
    // chown), et le conteneur non-root ne peut plus y écrire ("Permission
    // denied"). umbrelOS pré-crée ces dossiers avec le bon propriétaire ;
    // GravityOS ne le faisait pas encore — bug découvert en installant
    // réellement Nextcloud (mariadb en crash-loop, "data/db" recréé en root
    // par Docker car un chown fait seulement sur AppData/<id> avant "compose
    // up" ne suffit pas : "data/db" n'existait pas encore à ce moment-là).
    // Fix : extraire CHAQUE chemin hôte de bind-mount du compose (regex sur
    // les lignes "- /srv/volumes/...:..."), les créer un par un avant
    // "compose up", puis chown -R une fois tous les sous-dossiers présents.
    // uid 1000 = premier compte NAS créé (convention Debian/GravityOS, cf.
    // `useradd` dans build-iso.sh), cohérent avec l'hypothèse uid 1000 des
    // apps umbrel.
    const bindMountPaths = [...composeYaml.matchAll(/^\s*-\s+(\/srv\/volumes\/\S+?):/gm)].map(m => m[1]);
    for (const p of bindMountPaths) fs.mkdirSync(p, {recursive:true});
    // Fichiers que le catalogue dépose à l'installation (champ "seedFiles", ex. un script d'initialisation monté dans
    // le conteneur) : chemin relatif au dossier de données de l'app, jamais en dehors.
    for (const sf of app_.seedFiles || []) {
      const root = path.resolve(dataDir), target = path.resolve(root, sf.path);
      if (!target.startsWith(root + path.sep)) continue;
      fs.mkdirSync(path.dirname(target), {recursive:true});
      fs.writeFileSync(target, sf.content);
      fs.chmodSync(target, sf.mode ?? 0o644);
    }
    await execAsync(`chown -R 1000:1000 ${sh(dataDir)}`).catch(()=>{});
    const generated = generateSecrets(app_.secretVars);
    if (app_.urlVars?.length) {
      const ip = await nasIp();
      for (const name of app_.urlVars) generated[name] = ip;
    }
    writeEnvFile(dir, generated);
    if (app_.hasUserFacingPassword && generated.APP_PASSWORD) {
      fs.writeFileSync(path.join(dir, "credentials.json"), JSON.stringify({ password: generated.APP_PASSWORD }), { mode: 0o600 });
    }
    const jobId = runJob(composeUpCmd(dir, "up -d", retagPinnedImagesCmd(composeYaml)), async (ok) => {
      // Callback fire-and-forget — une erreur ici (ex: écriture disque du
      // fichier de raccourcis) ne doit jamais faire tomber tout le service ;
      // aussi ce qui explique un cas réel observé : app installée avec succès
      // mais raccourci manquant malgré la case cochée, sans la moindre trace.
      try {
        if (!ok || !createShortcut || !app_.hostPorts?.[0]) return;
        const ip = await nasIp();
        const list = loadAppShortcuts();
        if (!list.some(s => s.storeAppId === id)) {
          // Quelques apps (ex: Frigate, dont le port principal est en fait le
          // proxy nginx authentifié intégré) ne répondent qu'en HTTPS
          // (certificat auto-signé) sur leur port publié — usesHttps marqué
          // manuellement dans le catalogue au cas par cas, découvert en
          // testant réellement le port (curl http:// donnait 400 Bad
          // Request, seul https:// répondait avec le vrai contenu).
          const scheme = app_.usesHttps ? "https" : "http";
          // webPath (optionnel, ex. "/web" pour Plex) : la racine du port ne sert pas l'interface de toutes les apps.
          list.push({ id: crypto.randomBytes(6).toString("hex"), name: app_.name, url: `${scheme}://${ip}:${app_.hostPorts[0]}${app_.webPath || ""}`, icon: app_.icon, storeAppId: id });
          saveAppShortcuts(list);
        }
      } catch (e) { console.error(`Création du raccourci Magasin (${id}) échouée:`, e.message); }
    });
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.get("/api/store/apps/:id/credentials", auth, (req,res)=>{
  const id = req.params.id.replace(/[^a-zA-Z0-9_-]/g,"");
  try {
    if (NATIVE_APPS.some(a => a.id === id)) {
      const f = nativeCredFile(id);
      return res.json(fs.existsSync(f) ? JSON.parse(fs.readFileSync(f, "utf8")) : {});
    }
    const file = path.join(storeDir(id), "credentials.json");
    res.json(fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")) : {});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// Mise à jour d'une application native (AMP) depuis sa fiche du Magasin.
const nativeUpdating = new Set();
app.get("/api/store/apps/:id/update", auth, async (req,res)=>{
  const nat = NATIVE_APPS.find(a => a.id === req.params.id.replace(/[^a-zA-Z0-9_-]/g,""));
  if (!nat?.updateScript || !nat.isInstalled()) return res.status(404).json({error:"Mise à jour non disponible pour cette application"});
  res.json({ ...(await nat.checkUpdate()), updating: nativeUpdating.has(nat.id) });
});
app.post("/api/store/apps/:id/update", auth, (req,res)=>{
  const appId = req.params.id.replace(/[^a-zA-Z0-9_-]/g,"");
  if (!NATIVE_APPS.some(a => a.id === appId)) return startStoreAppUpdate(appId, req, res);
  const nat = NATIVE_APPS.find(a => a.id === req.params.id.replace(/[^a-zA-Z0-9_-]/g,""));
  if (!nat?.updateScript || !nat.isInstalled()) return res.status(404).json({error:"Mise à jour non disponible pour cette application"});
  if (nativeUpdating.has(nat.id)) return res.status(409).json({error:`Une mise à jour de ${nat.name} est déjà en cours`});
  nativeUpdating.add(nat.id);
  const jobId = runJob(nat.updateScript(), (ok) => { nativeUpdating.delete(nat.id); if (ok) resolveNotification(`native-update:${nat.id}`); });
  res.json({ok:true, jobId});
});
app.post("/api/store/apps/:id/uninstall", auth, async(req,res)=>{
  const id = req.params.id.replace(/[^a-zA-Z0-9_-]/g,"");
  const nat = NATIVE_APPS.find(a => a.id === id);
  if (nat) {
    if (!nat.isInstalled()) return res.status(404).json({error:"Application non installée"});
    const jobId = runJob(nat.uninstallScript(req.body?.deleteData === true), (ok) => {
      try {
        if (!ok) return;
        saveAppShortcuts(loadAppShortcuts().filter(s => s.storeAppId !== id));
        const st = loadNativeState(); delete st[id]; saveNativeState(st);
        try { fs.unlinkSync(nativeCredFile(id)); } catch {}
      } catch (e) { console.error(`Nettoyage de ${id} échoué:`, e.message); }
    });
    return res.json({ok:true, jobId});
  }
  const dir = storeDir(id);
  const composeFile = path.join(dir, "docker-compose.yml");
  if (!fs.existsSync(composeFile)) return res.status(404).json({error:"Application non installée"});
  // Choix explicite proposé dans le dialogue de désinstallation du Magasin
  // (case à cocher) — par défaut (champ absent) les données sont
  // conservées, comportement le plus sûr pour toute intégration existante
  // (compat scripts/API) qui n'enverrait pas encore ce champ.
  const deleteData = req.body?.deleteData === true;
  try {
    // Images utilisées par CETTE app, capturées avant "down" (le fichier
    // compose peut disparaître selon le choix ci-dessus une fois la
    // désinstallation faite).
    const images = [...fs.readFileSync(composeFile, "utf8").matchAll(/^\s*image:\s*(\S+)\s*$/gm)].map(m => m[1]);
    const cleanupCmd = deleteData
      ? `rm -rf ${sh(dir)}`
      : `rm -f ${[composeFile, path.join(dir,".env"), path.join(dir,"credentials.json")].map(f=>sh(f)).join(" ")}`;
    const jobId = runJob(`cd ${sh(dir)} && ${composeCmd()} down -v 2>&1 && ${cleanupCmd}`, async (ok) => {
      try {
        if (!ok) return;
        saveAppShortcuts(loadAppShortcuts().filter(s => s.storeAppId !== id));
        // Une image encore utilisée ailleurs (autre app du Magasin partageant
        // la même image de base, conteneur créé à la main...) ne doit pas
        // être supprimée — seulement celles devenues orphelines après ce
        // "down".
        if (!docker || !images.length) return;
        const remaining = await docker.listContainers({all:true});
        for (const image of images) {
          const stillUsed = remaining.some(c => c.Image === image);
          if (!stillUsed) await docker.getImage(image).remove({force:true}).catch(()=>{});
        }
      } catch (e) { console.error(`Nettoyage post-désinstallation Magasin (${id}) échoué:`, e.message); }
    });
    res.json({ok:true, jobId});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  RACCOURCIS D'APPLICATIONS — entrées ajoutées au menu "Applications" (grille
//  ouverte depuis le dock) pour les apps auto-hébergées (installées depuis le
//  Magasin, ou un conteneur/stack créé à la main avec la case "créer un
//  raccourci" cochée) : ouvrent une nouvelle fenêtre vers leur IP:port plutôt
//  qu'une app OS native gérée par le WindowManager.
// ══════════════════════════════════════════════════════════════════════════════
const APP_SHORTCUTS_FILE = `${CFG}/app-shortcuts.json`;
function loadAppShortcuts(){ try{ return JSON.parse(fs.readFileSync(APP_SHORTCUTS_FILE,"utf8")); } catch { return []; } }
function saveAppShortcuts(list){ fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(APP_SHORTCUTS_FILE, JSON.stringify(list,null,2)); }

// ══════════════════════════════════════════════════════════════════════════════
//  PRÉFÉRENCES UI — persistées sur le NAS (pas dans le localStorage du
//  navigateur) pour que la disposition du bureau (widgets, icônes,
//  raccourcis) et les autres réglages d'interface suivent l'utilisateur
//  quel que soit le PC/navigateur utilisé pour se connecter (signalé par
//  un utilisateur réel : disposition perdue en changeant de machine).
//  Un seul fichier, plusieurs clés (desktopItems, theme, wallpaper, ...) —
//  chaque contexte React continue d'utiliser localStorage comme cache
//  instantané au premier rendu, mais lit/écrit aussi ici.
// ══════════════════════════════════════════════════════════════════════════════
const UI_PREFS_FILE = `${CFG}/ui-preferences.json`;
function loadUiPrefs(){ try{ return JSON.parse(fs.readFileSync(UI_PREFS_FILE,"utf8")); } catch { return {}; } }
function saveUiPrefs(obj){ fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(UI_PREFS_FILE, JSON.stringify(obj,null,2)); }
app.get("/api/preferences/:key", auth, (req,res) => {
  const prefs = loadUiPrefs();
  const has = Object.prototype.hasOwnProperty.call(prefs, req.params.key);
  res.json({ value: has ? prefs[req.params.key] : null });
});
app.put("/api/preferences/:key", auth, (req,res) => {
  try {
    const prefs = loadUiPrefs();
    prefs[req.params.key] = req.body?.value ?? null;
    saveUiPrefs(prefs);
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

async function nasIp() {
  try {
    const list = await si.networkInterfaces();
    const arr = Array.isArray(list) ? list : [list];
    const iface = arr.find(i=>i.ip4 && !i.internal && i.operstate==="up") || arr.find(i=>i.ip4 && !i.internal);
    return iface?.ip4 || "127.0.0.1";
  } catch { return "127.0.0.1"; }
}

// État "en cours d'exécution" par raccourci — pour griser l'icône d'une VM
// ou d'une app du Magasin éteinte (demande explicite de l'utilisateur),
// plutôt que de laisser l'icône identique qu'elle soit joignable ou non.
// Uniquement calculé pour les raccourcis rattachés à une VM ou une app du
// Magasin (les seuls dont l'état peut être vérifié de façon fiable) —
// "running" reste absent pour un raccourci manuel/URL classique.
app.get("/api/app-shortcuts", auth, async(req,res)=>{
  try {
    const list = loadAppShortcuts();
    const containers = list.some(s=>(s.storeAppId && !NATIVE_APPS.some(a => a.id === s.storeAppId)) || s.stackName) && docker
      ? await docker.listContainers({all:true}).catch(()=>[])
      : [];
    const withStatus = await Promise.all(list.map(async(s)=>{
      if (s.vmName) return { ...s, running: await vmIsRunning(s.vmName).catch(()=>false) };
      // App native (AMP...) : pas de projet Compose à démarrer/arrêter — on
      // n'expose pas storeAppId (le bureau s'en servait pour "démarrer" un
      // projet inexistant et grisait l'icône), mais nativeAppId pour le lien
      // avec la fiche du Magasin.
      if (s.storeAppId && NATIVE_APPS.some(a => a.id === s.storeAppId)) {
        const { storeAppId, ...rest } = s;
        return { ...rest, nativeAppId: storeAppId };
      }
      if (s.storeAppId) {
        const project = `store-${s.storeAppId}`;
        const running = containers.some(c => c.Labels?.["com.docker.compose.project"] === project && c.State === "running");
        return { ...s, running, projectName: project };
      }
      // Projet créé à la main : démarrable/arrêtable depuis son icône, comme une app du Magasin
      if (s.stackName) {
        const running = containers.some(c => String(c.Labels?.["com.docker.compose.project"] || "").toLowerCase() === s.stackName.toLowerCase() && c.State === "running");
        return { ...s, running, projectName: s.stackName };
      }
      return s;
    }));
    res.json(withStatus);
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.post("/api/app-shortcuts", auth, async(req,res)=>{
  const { id, name, ip, port, icon, https, vmName, dynamic, url, storeAppId, hidden, stackName } = req.body;
  if (!name || !String(name).trim()) return res.status(400).json({error:"Nom requis"});
  try {
    const baseId = id || crypto.randomBytes(6).toString("hex");
    let entry;
    if (url) {
      // Mode "URL" : l'utilisateur maîtrise tout (chemin, port non
      // standard...) — aucune reconstruction, juste une validation basique.
      let parsed;
      try { parsed = new URL(String(url)); } catch { return res.status(400).json({error:"URL invalide"}); }
      if (!["http:","https:"].includes(parsed.protocol)) return res.status(400).json({error:"Seuls http:// et https:// sont acceptés"});
      entry = { id: baseId, name: String(name).trim(), url: parsed.toString(), icon: icon || null };
    } else {
      const safePort = parseInt(port,10);
      if (!safePort || safePort<1 || safePort>65535) return res.status(400).json({error:"Port invalide"});
      if (dynamic && vmName) {
        // Mode "dynamique" pour une VM : pas d'IP figée à la création
        // (attribuée par DHCP, peut changer d'un démarrage à l'autre) — le
        // frontend résout l'IP réelle via GET /api/vms/:n/ip au moment du
        // clic. port/https/vmName stockés, "url" absent tant que non résolu.
        entry = { id: baseId, name: String(name).trim(), vmName: String(vmName), dynamic: true, port: safePort, https: !!https, icon: icon || null };
      } else {
        // Mode "IP manuelle"
        const scheme = https ? "https" : "http";
        const safeIp = (ip && String(ip).trim()) || await nasIp();
        entry = { id: baseId, name: String(name).trim(), url: `${scheme}://${safeIp}:${safePort}`, icon: icon || null };
      }
    }
    // "vmName" sert aussi de simple étiquette de provenance (même hors mode
    // dynamique) pour que l'assistant d'édition d'une VM puisse retrouver le
    // raccourci déjà créé pour elle, peu importe le mode choisi — sans ça,
    // rouvrir l'édition et cocher la case à nouveau créait un doublon à
    // chaque fois (signalé par un utilisateur réel).
    if (vmName && !entry.vmName) entry.vmName = String(vmName);
    // Même principe pour "storeAppId" — posé par le bouton "Modifier" du
    // détail d'une app du Magasin (recréer/éditer son raccourci), requis
    // pour que le statut "running" et le nettoyage à la désinstallation
    // continuent de fonctionner sur un raccourci recréé/édité ici plutôt
    // qu'automatiquement à l'installation.
    if (storeAppId) entry.storeAppId = String(storeAppId);
    // Projet Docker créé à la main auquel ce raccourci est rattaché (simple
    // étiquette : permet à l'app Docker de retrouver/supprimer "son" raccourci).
    if (stackName) entry.stackName = String(stackName).replace(/[^a-zA-Z0-9_-]/g, "");
    // Masque l'icône du menu Applications et du bureau sans supprimer le
    // raccourci (nom/URL/icône restent en mémoire) — bouton "Modifier" du
    // détail d'une app du Magasin, demande explicite : pouvoir désactiver
    // l'icône d'une app qu'on ne veut pas voir dans ces deux endroits sans
    // perdre la config si on change d'avis ensuite.
    if (typeof hidden === "boolean") entry.hidden = hidden;
    const list = loadAppShortcuts();
    const idx = list.findIndex(s => s.id === baseId);
    if (idx !== -1) list[idx] = entry; else list.push(entry);
    saveAppShortcuts(list);
    res.json({ok:true, shortcut:entry});
  } catch(e){ res.status(500).json({error:e.message}); }
});

app.delete("/api/app-shortcuts/:id", auth, (req,res)=>{
  saveAppShortcuts(loadAppShortcuts().filter(s=>s.id!==req.params.id));
  res.json({ok:true});
});

// ── Réseaux Docker ────────────────────────────────────────────────────────────
app.get("/api/docker/networks", auth, async(req,res)=>{
  if(!docker) return res.json([]);
  try {
    // listNetworks() ne renseigne pas "Containers" (seulement inspect) : d'où
    // "0 conteneur" partout et un bouton Supprimer actif sur un réseau utilisé.
    // On compte les conteneurs (démarrés ou arrêtés) rattachés à chaque réseau.
    const [nets, allContainers] = await Promise.all([docker.listNetworks(), docker.listContainers({all:true}).catch(()=>[])]);
    const perNetwork = {};
    for (const c of allContainers) for (const id of Object.values(c.NetworkSettings?.Networks || {}).map(x => x.NetworkID)) perNetwork[id] = (perNetwork[id] || 0) + 1;
    res.json(nets.map(n=>({
      id: n.Id.slice(0,12),
      name: n.Name,
      driver: n.Driver,
      scope: n.Scope,
      subnet: n.IPAM?.Config?.[0]?.Subnet || "—",
      containers: perNetwork[n.Id] || 0,
    })));
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/docker/networks", auth, async(req,res)=>{
  const { name, driver, internal, subnet, gateway } = req.body;
  if(!name || !/^[a-zA-Z0-9][a-zA-Z0-9_.-]*$/.test(name)) return res.status(400).json({error:"Nom de réseau invalide"});
  if(!docker) return res.status(500).json({error:"Docker indisponible"});
  try {
    const opts = { Name:name, Driver: driver||"bridge", Internal: !!internal };
    if (subnet) opts.IPAM = { Config: [ gateway ? {Subnet:subnet, Gateway:gateway} : {Subnet:subnet} ] };
    await docker.createNetwork(opts);
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// bridge/host/none sont les réseaux prédéfinis de Docker — le daemon refuse
// déjà nativement leur suppression, mais on le vérifie ici aussi pour un
// message d'erreur clair plutôt qu'une erreur Docker brute
app.delete("/api/docker/networks/:id", auth, async(req,res)=>{
  if(!docker) return res.status(500).json({error:"Docker indisponible"});
  try {
    const info = await docker.getNetwork(req.params.id).inspect();
    if (["bridge","host","none"].includes(info.Name)) return res.status(400).json({error:"Réseau par défaut — impossible à supprimer"});
    await docker.getNetwork(req.params.id).remove();
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  BACKUP — local / USB / distant (FTP, SMB) — config NAS, Docker, VMs, Volumes
// ══════════════════════════════════════════════════════════════════════════════
const BACKUP_REMOTES = `${CFG}/backup-remotes.json`;
function loadRemotes(){ try{ return JSON.parse(fs.readFileSync(BACKUP_REMOTES,"utf8")); } catch{ return []; } }
function saveRemotes(r){ fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(BACKUP_REMOTES, JSON.stringify(r,null,2), { mode: 0o600 }); fs.chmodSync(BACKUP_REMOTES, 0o600); }

// Destinations "remote" enregistrées (FTP/SMB) — le mot de passe n'est jamais renvoyé au client
app.get("/api/backup/remotes", auth, (req,res)=> res.json(loadRemotes().map(({password,...r})=>r)) );
app.post("/api/backup/remotes", auth, (req,res)=>{
  const { name, type, host, port, path:rp, user, password } = req.body;
  if(!name || !["ftp","smb"].includes(type) || !host) return res.status(400).json({error:"Champs requis manquants (nom, type, hôte)"});
  const remotes = loadRemotes();
  remotes.push({ id:crypto.randomBytes(6).toString("hex"), name, type, host, port:port||(type==="ftp"?21:445), path:rp||"/", user:user||"", password:password||"" });
  saveRemotes(remotes);
  res.json({ok:true});
});
app.delete("/api/backup/remotes/:id", auth, (req,res)=>{ saveRemotes(loadRemotes().filter(r=>r.id!==req.params.id)); res.json({ok:true}); });

// Destinations "locales" utilisables : volumes NAS + clés USB montées
app.get("/api/backup/local-targets", auth, async(req,res)=>{
  try {
    const targets = [];
    fs.mkdirSync(VOL_ROOT,{recursive:true});
    for (const name of fs.readdirSync(VOL_ROOT)) targets.push({ label:"Volume : "+name, path:path.join(VOL_ROOT,name) });
    const flat = lsblkFlat(await lsblkTree());
    for (const d of flat.filter(x=>x.tran==="usb" && x.mountpoint)) targets.push({ label:"Clé USB : "+d.mountpoint, path:d.mountpoint });
    res.json(targets);
  } catch(e){ res.status(500).json({error:e.message}); }
});

// Construit la commande shell d'une sauvegarde (archive + envoi vers la
// destination). Partagée entre le lancement à la demande (/api/backup/run)
// et les tâches planifiées (backup/tasks) pour ne pas dupliquer la logique.
// Inclut un marqueur SIZE_BYTES et un test d'intégrité (tar -tzf) dans le
// log de sortie, exploités par startTaskRun() pour mettre à jour la tâche.
function buildBackupCmd({ scope, volumes, folders, destType, destPath, remoteId, taskId }) {
  const sc = Array.isArray(scope) ? scope : [];
  if (!sc.length) throw new Error("Sélectionnez au moins un élément à sauvegarder");
  const stamp = new Date().toISOString().replace(/[:.]/g,"-");
  const archivePrefix = taskId ? `gravityos-backup-${taskId}-` : "gravityos-backup-";
  const archiveName = `${archivePrefix}${stamp}.tar.gz`;
  const tmpFile = `/tmp/${archiveName}`;
  const paths = [];
  let pre = "";
  if (sc.includes("config")) for (const p of ["/etc/gravity","/etc/samba/smb.conf","/etc/exports"]) if (fs.existsSync(p)) paths.push(p);
  if (sc.includes("docker") && fs.existsSync(COMPOSE_DIR)) paths.push(COMPOSE_DIR);
  if (sc.includes("docker")) for (const st of allStacks()) if (!st.dir.startsWith(COMPOSE_DIR + path.sep)) paths.push(st.dir);
  if (sc.includes("vms")) {
    pre += `mkdir -p /tmp/gravity-vm-defs && for vm in $(virsh --connect qemu:///system list --all --name 2>/dev/null); do virsh --connect qemu:///system dumpxml "$vm" > "/tmp/gravity-vm-defs/$vm.xml" 2>/dev/null; done\n`;
    paths.push("/tmp/gravity-vm-defs");
  }
  if (sc.includes("volumes") && Array.isArray(volumes)) {
    for (const v of volumes) { const p = path.join(VOL_ROOT, String(v).replace(/[^a-zA-Z0-9_-]/g,"")); if (fs.existsSync(p)) paths.push(p); }
  }
  if (sc.includes("folders") && Array.isArray(folders)) {
    for (const f of folders) { if (isPathAllowed(f) && fs.existsSync(f)) paths.push(f); }
  }
  if (!paths.length) throw new Error("Rien à sauvegarder pour cette sélection");

  let sendCmd;
  if (destType==="local" || destType==="usb") {
    if (!destPath) throw new Error("Destination requise");
    sendCmd = `mkdir -p ${sh(destPath)} && cp ${sh(tmpFile)} ${sh(path.join(destPath,archiveName))}`;
  } else if (destType==="ftp" || destType==="smb") {
    const r = loadRemotes().find(x=>x.id===remoteId);
    if (!r) throw new Error("Destination distante introuvable");
    const rpath = r.path.endsWith("/") ? r.path : r.path+"/";
    sendCmd = r.type==="ftp"
      ? `curl -sS -T ${sh(tmpFile)} ${sh(`ftp://${r.host}:${r.port}${rpath}${archiveName}`)} --user ${sh(r.user+":"+r.password)}`
      : `smbclient ${sh("//"+r.host+"/"+r.path)} -U ${sh(r.user+"%"+r.password)} -c ${sh("put "+tmpFile+" "+archiveName)}`;
  } else throw new Error("Type de destination invalide");

  return `${pre}tar -czf ${sh(tmpFile)} ${paths.map(sh).join(" ")} 2>&1
echo "Archive créée : $(du -h ${sh(tmpFile)} | cut -f1)"
echo "SIZE_BYTES:$(stat -c%s ${sh(tmpFile)} 2>/dev/null || echo 0)"
tar -tzf ${sh(tmpFile)} >/dev/null 2>&1 && echo "INTEGRITY_OK" || echo "INTEGRITY_FAIL"
${sendCmd} 2>&1
rm -f ${sh(tmpFile)}
echo "=== Sauvegarde envoyée avec succès ==="`;
}

// Lance une sauvegarde à la demande : scope = tableau parmi ["config","docker","vms","volumes"]
app.post("/api/backup/run", auth, async(req,res)=>{
  try {
    const cmd = buildBackupCmd(req.body);
    const jobId = runJob(cmd);
    res.json({ok:true, jobId});
  } catch(e){ res.status(400).json({error:e.message}); }
});

// ── Tâches de sauvegarde planifiées ───────────────────────────────────────────
// Modèle "tâche nommée" (cible + planification propre), différent des
// "remotes" ci-dessus (une simple destination FTP/SMB réutilisable). Une
// tâche référence un remote (cloud/nas) ou un chemin local, avec son propre
// intervalle de planification — cohérent avec le design déjà pensé côté
// frontend (BackupApp), que le modèle backend d'origine ne couvrait pas.
const BACKUP_TASKS_FILE = `${CFG}/backup-tasks.json`;
function loadTasks(){ try{ return JSON.parse(fs.readFileSync(BACKUP_TASKS_FILE,"utf8")); } catch { return []; } }
function saveTasks(t){ fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(BACKUP_TASKS_FILE, JSON.stringify(t,null,2)); }

const INTERVAL_MS = { "Quotidien": 86400000, "Hebdomadaire": 7*86400000, "Mensuel": 30*86400000 };
function nextRunFor(t){
  if (t.scheduleInterval === "Manuel" || !t.lastBackup) return null;
  const ms = INTERVAL_MS[t.scheduleInterval];
  return ms ? new Date(new Date(t.lastBackup).getTime() + ms) : null;
}
function isDue(t){
  if (t.enabled === false || t.scheduleInterval === "Manuel" || t.status === "running") return false;
  if (!t.lastBackup) return true; // jamais lancée -> due dès que possible
  const next = nextRunFor(t);
  return !!next && next.getTime() <= Date.now();
}
function taskTarget(t){
  if (t.type === "local") return { provider:"Disque local", location:"Interne", directory: t.destPath||"—", remoteId:null };
  const r = loadRemotes().find(x=>x.id===t.remoteId);
  if (!r) return { provider:"Destination distante", location:"—", directory:"—", remoteId:t.remoteId||null };
  return { provider: r.type==="ftp" ? "Serveur FTP" : "Partage SMB", location: r.host, directory: r.path, remoteId: r.id };
}
// Décrit les dossiers/éléments réellement inclus dans l'archive, pour
// affichage dans "Paramètres de la tâche" (remplace l'ancien champ libre
// "Dossier partagé" qui n'était jamais rattaché à ce qui était vraiment
// sauvegardé).
function describeSources(t){
  const sc = Array.isArray(t.scope) ? t.scope : [];
  const parts = [];
  if (sc.includes("config")) parts.push("Configuration système (/etc/gravity)");
  if (sc.includes("docker")) parts.push("Docker (compose)");
  if (sc.includes("vms")) parts.push("Machines virtuelles");
  if (sc.includes("volumes")) {
    const vols = Array.isArray(t.volumes) ? t.volumes : [];
    parts.push(vols.length ? `Volumes : ${vols.join(", ")}` : "Volumes (aucun sélectionné)");
  }
  if (sc.includes("folders")) {
    const fol = Array.isArray(t.folders) ? t.folders : [];
    parts.push(fol.length ? `Dossiers : ${fol.join(", ")}` : "Dossiers (aucun sélectionné)");
  }
  return parts.join(" · ") || "—";
}
function taskView(t){
  let nextScheduled;
  if (t.enabled === false) nextScheduled = "Désactivée";
  else if (t.scheduleInterval === "Manuel") nextScheduled = "Manuel";
  else if (t.status === "running") nextScheduled = "En cours";
  else if (!t.lastBackup) nextScheduled = "Dès que possible";
  else nextScheduled = nextRunFor(t)?.toISOString() || "—";
  return {
    id: t.id, name: t.name, type: t.type, status: t.status,
    enabled: t.enabled !== false,
    lastBackup: t.lastBackup, nextScheduled, keepVersions: t.keepVersions||5,
    target: { ...taskTarget(t), sizeGb: t.sizeGb||0, lastIntegrityCheck: t.lastIntegrityCheck },
    settings: {
      folder: describeSources(t),
      fileFilters: t.fileFilters ? "Activé" : "Désactivé",
      scheduleTime: t.scheduleTime, scheduleInterval: t.scheduleInterval,
      scope: t.scope, volumes: t.volumes||[], folders: t.folders||[],
    },
    // Historique des dernières exécutions (succès/erreur + log), le plus récent en premier
    history: (t.history||[]).slice().reverse(),
  };
}

// Liste les versions (archives) déjà envoyées pour une tâche donnée — utilisé
// par le bouton "Liste des versions" et par la purge automatique (keepVersions).
// Support complet pour le local ; best-effort pour FTP/SMB (listing distant).
async function listTaskVersions(t){
  const prefix = `gravityos-backup-${t.id}-`;
  if (t.type === "local") {
    if (!t.destPath) return [];
    try {
      return fs.readdirSync(t.destPath)
        .filter(f=>f.startsWith(prefix) && f.endsWith(".tar.gz"))
        .map(f=>{
          const st = fs.statSync(path.join(t.destPath,f));
          return { name:f, size:st.size, date:st.mtime.toISOString() };
        })
        .sort((a,b)=> b.date.localeCompare(a.date));
    } catch { return []; }
  }
  const r = loadRemotes().find(x=>x.id===t.remoteId);
  if (!r) return [];
  const rpath = r.path.endsWith("/") ? r.path : r.path+"/";
  try {
    if (r.type === "ftp") {
      const { stdout } = await execAsync(`curl -sS --user ${sh(r.user+":"+r.password)} ${sh(`ftp://${r.host}:${r.port}${rpath}`)}`);
      return stdout.split("\n").map(l=>l.trim()).filter(Boolean)
        .map(l=>l.split(/\s+/).pop())
        .filter(name=>name && name.startsWith(prefix) && name.endsWith(".tar.gz"))
        .map(name=>({ name, size:null, date:null }));
    } else {
      const { stdout } = await execAsync(`smbclient ${sh("//"+r.host+"/"+r.path)} -U ${sh(r.user+"%"+r.password)} -c ${sh("ls "+prefix+"*")}`);
      return stdout.split("\n")
        .map(l=>l.trim().match(/^(\S+\.tar\.gz)\s+[AD]?\s+(\d+)/))
        .filter(Boolean)
        .map(m=>({ name:m[1], size:parseInt(m[2],10)||null, date:null }));
    }
  } catch { return []; }
}

// Supprime les versions les plus anciennes au-delà de keepVersions — appelé
// après chaque sauvegarde réussie. Best-effort : une erreur de suppression
// distante n'échoue pas la tâche (le prochain cycle réessaiera).
async function pruneVersions(t){
  const keep = t.keepVersions || 5;
  const versions = await listTaskVersions(t);
  const excess = versions.slice(keep);
  if (!excess.length) return;
  for (const v of excess) {
    try {
      if (t.type === "local") {
        fs.unlinkSync(path.join(t.destPath, v.name));
      } else {
        const r = loadRemotes().find(x=>x.id===t.remoteId);
        if (!r) continue;
        const rpath = r.path.endsWith("/") ? r.path : r.path+"/";
        if (r.type === "ftp") {
          await execAsync(`curl -sS --user ${sh(r.user+":"+r.password)} -Q ${sh("DELE "+v.name)} ${sh(`ftp://${r.host}:${r.port}${rpath}`)}`);
        } else {
          await execAsync(`smbclient ${sh("//"+r.host+"/"+r.path)} -U ${sh(r.user+"%"+r.password)} -c ${sh("rm "+v.name)}`);
        }
      }
    } catch (e) { console.error("Purge version échouée:", v.name, e.message); }
  }
}

// Lance réellement une tâche (planifiée ou manuelle) et met à jour son état
// une fois le job terminé — partagé par le déclenchement manuel et le scheduler.
function startTaskRun(taskId){
  const tasks = loadTasks();
  const t = tasks.find(x=>x.id===taskId);
  if (!t || t.status === "running") return;
  t.status = "running";
  saveTasks(tasks);
  let cmd;
  try {
    cmd = buildBackupCmd({
      scope: t.scope, volumes: t.volumes, folders: t.folders,
      destType: t.type === "local" ? "local" : (loadRemotes().find(r=>r.id===t.remoteId)?.type || "ftp"),
      destPath: t.destPath, remoteId: t.remoteId, taskId: t.id,
    });
  } catch (e) {
    const tasks2 = loadTasks(); const t2 = tasks2.find(x=>x.id===taskId);
    if (t2) {
      t2.status = "warning"; saveTasks(tasks2);
      pushNotification({ key: `backup-failed:${taskId}`, type: "error", action: NOTIF_ACTION.backup, title: `Échec de la sauvegarde « ${t2.name} »`, message: String(e?.message || e).slice(0, 200), emailBody: `La sauvegarde « ${t2.name} » n'a pas pu démarrer. Consultez Sauvegarde dans GravityOS.` });
    }
    return;
  }
  runJob(cmd, (ok, log) => {
    const tasks2 = loadTasks();
    const t2 = tasks2.find(x=>x.id===taskId);
    if (!t2) return;
    const wasFailing = t2.status === "warning";
    t2.status = ok ? "success" : "warning";
    if (!ok && !wasFailing) {
      pushNotification({ key: `backup-failed:${taskId}`, type: "error", action: NOTIF_ACTION.backup, title: `Échec de la sauvegarde « ${t2.name} »`, message: String(log || "").trim().slice(-200) || "Aucun détail dans le journal.", emailBody: `La sauvegarde « ${t2.name} » a échoué. Consultez son journal dans l'application Sauvegarde.` });
    } else if (ok) resolveNotification(`backup-failed:${taskId}`);
    t2.lastBackup = new Date().toISOString();
    const sizeMatch = log.match(/SIZE_BYTES:(\d+)/);
    if (sizeMatch) t2.sizeGb = Math.round((parseInt(sizeMatch[1],10)/1e9)*100)/100;
    if (log.includes("INTEGRITY_OK")) t2.lastIntegrityCheck = t2.lastBackup;
    t2.history = [...(t2.history||[]), { date:t2.lastBackup, ok, sizeGb:t2.sizeGb, log: log.slice(-4000) }].slice(-20);
    saveTasks(tasks2);
    if (ok) pruneVersions(t2).catch(()=>{});
  });
}

// Vérifie toutes les minutes si une tâche planifiée est due (façon cron léger)
setInterval(() => {
  for (const t of loadTasks()) if (isDue(t)) startTaskRun(t.id);
}, 60000);

function validateTaskPayload(body, { requireDest }) {
  const { name, type, destPath, remoteId, scope, folders, keepVersions } = body;
  if (!name) throw new Error("Nom requis");
  if (!["local","cloud","nas"].includes(type)) throw new Error("Type invalide (local, cloud ou nas)");
  if (type !== "local" && requireDest && !loadRemotes().some(r=>r.id===remoteId)) throw new Error("Destination distante introuvable — créez d'abord un remote");
  if (type === "local" && requireDest) {
    if (!destPath) throw new Error("Chemin local requis");
    if (!isPathAllowed(destPath)) throw new Error("Chemin non autorisé");
  }
  if (!Array.isArray(scope) || !scope.length) throw new Error("Sélectionnez au moins un élément à sauvegarder");
  if (scope.includes("folders")) {
    if (!Array.isArray(folders) || !folders.length) throw new Error("Sélectionnez au moins un dossier à sauvegarder");
    if (folders.some(f=>!isPathAllowed(f))) throw new Error("Un des dossiers sélectionnés n'est pas autorisé");
  }
  const kv = parseInt(keepVersions,10);
  if (kv && kv < 1) throw new Error("Nombre de versions invalide");
}

app.get("/api/backup/tasks", auth, (req,res) => res.json(loadTasks().map(taskView)));
app.post("/api/backup/tasks", auth, (req,res) => {
  try { validateTaskPayload(req.body, {requireDest:true}); } catch(e){ return res.status(400).json({error:e.message}); }
  const { name, type, destPath, remoteId, scope, volumes, folders, fileFilters, scheduleTime, scheduleInterval, keepVersions } = req.body;
  const tasks = loadTasks();
  tasks.push({
    id: crypto.randomBytes(6).toString("hex"), name, type,
    destPath: type === "local" ? destPath : undefined,
    remoteId: type !== "local" ? remoteId : undefined,
    scope: Array.isArray(scope) && scope.length ? scope : ["config"],
    volumes: Array.isArray(volumes) ? volumes : [],
    folders: Array.isArray(folders) ? folders : [],
    fileFilters: !!fileFilters,
    scheduleTime: /^\d{2}:\d{2}$/.test(scheduleTime) ? scheduleTime : "02:00",
    scheduleInterval: ["Quotidien","Hebdomadaire","Mensuel","Manuel"].includes(scheduleInterval) ? scheduleInterval : "Quotidien",
    keepVersions: parseInt(keepVersions,10) || 5,
    lastBackup: null, lastIntegrityCheck: null, sizeGb: 0, status: "never", history: [], enabled: true,
  });
  saveTasks(tasks);
  res.json({ok:true});
});
app.put("/api/backup/tasks/:id", auth, (req,res) => {
  const tasks = loadTasks();
  const t = tasks.find(x=>x.id===req.params.id);
  if (!t) return res.status(404).json({error:"Tâche introuvable"});
  if (t.status === "running") return res.status(409).json({error:"Impossible de modifier une tâche en cours d'exécution"});
  try { validateTaskPayload(req.body, {requireDest:true}); } catch(e){ return res.status(400).json({error:e.message}); }
  const { name, type, destPath, remoteId, scope, volumes, folders, fileFilters, scheduleTime, scheduleInterval, keepVersions } = req.body;
  Object.assign(t, {
    name, type,
    destPath: type === "local" ? destPath : undefined,
    remoteId: type !== "local" ? remoteId : undefined,
    scope: Array.isArray(scope) && scope.length ? scope : ["config"],
    volumes: Array.isArray(volumes) ? volumes : [],
    folders: Array.isArray(folders) ? folders : [],
    fileFilters: !!fileFilters,
    scheduleTime: /^\d{2}:\d{2}$/.test(scheduleTime) ? scheduleTime : "02:00",
    scheduleInterval: ["Quotidien","Hebdomadaire","Mensuel","Manuel"].includes(scheduleInterval) ? scheduleInterval : "Quotidien",
    keepVersions: parseInt(keepVersions,10) || 5,
  });
  saveTasks(tasks);
  res.json({ok:true});
});
app.post("/api/backup/tasks/:id/enabled", auth, (req,res) => {
  const tasks = loadTasks();
  const t = tasks.find(x=>x.id===req.params.id);
  if (!t) return res.status(404).json({error:"Tâche introuvable"});
  t.enabled = !!req.body.enabled;
  saveTasks(tasks);
  res.json({ok:true});
});
app.delete("/api/backup/tasks/:id", auth, (req,res) => { saveTasks(loadTasks().filter(t=>t.id!==req.params.id)); res.json({ok:true}); });
app.post("/api/backup/tasks/:id/run", auth, (req,res) => {
  const t = loadTasks().find(x=>x.id===req.params.id);
  if (!t) return res.status(404).json({error:"Tâche introuvable"});
  if (t.status === "running") return res.status(409).json({error:"Cette tâche est déjà en cours"});
  startTaskRun(t.id);
  res.json({ok:true});
});
app.get("/api/backup/tasks/:id/versions", auth, async(req,res) => {
  const t = loadTasks().find(x=>x.id===req.params.id);
  if (!t) return res.status(404).json({error:"Tâche introuvable"});
  try { res.json(await listTaskVersions(t)); } catch(e){ res.status(500).json({error:e.message}); }
});

// Liste les archives de sauvegarde (*.tar.gz) trouvées sur les volumes/clés USB
app.get("/api/backup/archives", auth, async(req,res)=>{
  try {
    const targets = [];
    fs.mkdirSync(VOL_ROOT,{recursive:true});
    for (const name of fs.readdirSync(VOL_ROOT)) targets.push(path.join(VOL_ROOT,name));
    const flat = lsblkFlat(await lsblkTree());
    for (const d of flat.filter(x=>x.tran==="usb" && x.mountpoint)) targets.push(d.mountpoint);
    const archives = [];
    for (const dir of targets) {
      try { for (const f of fs.readdirSync(dir)) if (f.endsWith(".tar.gz") && f.startsWith("gravityos-backup-")) archives.push(path.join(dir,f)); } catch {}
    }
    res.json(archives);
  } catch(e){ res.status(500).json({error:e.message}); }
});

// Importer une configuration NAS depuis une archive de sauvegarde déjà présente
// sur un volume/clé USB (pas d'upload navigateur — cohérent avec le reste de
// l'appli qui pilote tout via des chemins locaux, pas de multipart/form-data)
app.post("/api/settings/import-config", auth, (req,res)=>{
  const { archivePath } = req.body;
  if(!archivePath || !fs.existsSync(archivePath)) return res.status(400).json({error:"Archive introuvable à ce chemin"});
  const cmd = `
    tar -tzf ${sh(archivePath)} etc/gravity >/dev/null 2>&1 || { echo "Cette archive ne contient pas de configuration NAS (créez une sauvegarde avec 'Config NAS' cochée)"; exit 1; }
    tar -xzf ${sh(archivePath)} -C / etc/gravity etc/samba/smb.conf etc/exports 2>&1
    exportfs -ra 2>&1 || true
    systemctl reload smbd nmbd 2>&1 || true
    echo "=== Configuration importée — redémarrage de la WebUI dans 3s ==="
    (sleep 3 && systemctl restart gravity-webui) &
    disown
  `;
  const jobId = runJob(cmd);
  res.json({ok:true, jobId});
});

// ══════════════════════════════════════════════════════════════════════════════
//  PLANIFICATION — tâches génériques (commande shell ou script) exécutées sur
//  un horaire, façon "Planificateur des tâches" Synology. Système volontairement
//  séparé des tâches de sauvegarde ci-dessus (modèle différent : ici une simple
//  commande, pas de destination/scope/rétention) — demande explicite de
//  l'utilisateur pour un onglet Réglages dédié, indépendant de l'app Sauvegarde.
// ══════════════════════════════════════════════════════════════════════════════
const SCHEDULED_TASKS_FILE = `${CFG}/scheduled-tasks.json`;
function loadScheduledTasks(){ try{ return JSON.parse(fs.readFileSync(SCHEDULED_TASKS_FILE,"utf8")); } catch { return []; } }
function saveScheduledTasks(t){ fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(SCHEDULED_TASKS_FILE, JSON.stringify(t,null,2)); }

// Calcule la prochaine exécution. Contrairement aux tâches de sauvegarde
// (INTERVAL_MS relatif au dernier lancement, l'heure choisie n'étant en
// réalité jamais utilisée pour le calcul), ici l'heure configurée compte
// vraiment — cohérent avec le vrai Planificateur des tâches Synology pris en
// référence par l'utilisateur (ex: "tous les jours à 2h", pas "toutes les 24h
// depuis le dernier lancement").
function nextScheduledRun(t){
  if (t.enabled === false) return null;
  const now = new Date();
  if (t.scheduleInterval === "Personnalisé") {
    const base = t.lastRun ? new Date(t.lastRun) : new Date(t.createdAt || now);
    return new Date(base.getTime() + Math.max(1, parseInt(t.intervalMinutes,10)||60) * 60000);
  }
  const [h,m] = /^\d{2}:\d{2}$/.test(t.scheduleTime) ? t.scheduleTime.split(":").map(Number) : [2,0];
  const candidate = new Date(now);
  candidate.setSeconds(0,0);
  candidate.setHours(h,m,0,0);
  if (t.scheduleInterval === "Hebdomadaire") {
    const targetDay = Number.isInteger(t.weekday) ? t.weekday : 0;
    const diff = (targetDay - candidate.getDay() + 7) % 7;
    candidate.setDate(candidate.getDate() + diff);
    if (candidate <= now) candidate.setDate(candidate.getDate() + 7);
  } else if (t.scheduleInterval === "Mensuel") {
    const targetDay = Math.min(Math.max(parseInt(t.dayOfMonth,10)||1,1), 28);
    candidate.setDate(targetDay);
    if (candidate <= now) { candidate.setMonth(candidate.getMonth()+1); candidate.setDate(targetDay); }
  } else if (candidate <= now) {
    candidate.setDate(candidate.getDate() + 1); // Quotidien
  }
  return candidate;
}
function scheduledTaskIsDue(t){
  if (t.enabled === false || t.status === "running") return false;
  const next = nextScheduledRun(t);
  return !!next && next.getTime() <= Date.now();
}
function scheduledTaskView(t){
  return {
    id: t.id, name: t.name, enabled: t.enabled !== false, status: t.status || "idle",
    builtin: !!t.builtin, builtinType: t.builtinType,
    kind: t.kind, command: t.kind === "command" ? t.command : undefined, scriptPath: t.kind === "script" ? t.scriptPath : undefined,
    scheduleInterval: t.scheduleInterval, scheduleTime: t.scheduleTime, weekday: t.weekday, dayOfMonth: t.dayOfMonth, intervalMinutes: t.intervalMinutes,
    lastRun: t.lastRun || null, lastOk: t.lastOk ?? null,
    nextRun: nextScheduledRun(t)?.toISOString() || null,
    history: (t.history||[]).slice().reverse().map(h => ({ date:h.date, ok:h.ok, durationMs:h.durationMs })),
    lastLog: (t.history && t.history.length) ? t.history[t.history.length-1].log : "",
  };
}

// Vérifie (et télécharge si une nouvelle version existe) les images Docker
// actuellement utilisées par un conteneur — même principe qu'un Watchtower :
// "docker pull" ne perturbe pas un conteneur déjà démarré, seul un
// redémarrage/recréation applique l'image mise à jour (volontairement pas
// fait ici, demande explicite = "vérifier", pas "appliquer").
async function checkDockerImageUpdates() {
  if (!docker) return { count: 0, images: [], log: "Docker indisponible" };
  const containers = await docker.listContainers({all:true}).catch(()=>[]);
  const images = [...new Set(containers.map(c => c.Image))];
  const updated = [];
  const lines = [];
  for (const image of images) {
    try {
      const before = await docker.getImage(image).inspect().catch(() => null);
      await execAsync(`docker pull ${sh(image)} 2>&1`);
      const after = await docker.getImage(image).inspect().catch(() => null);
      if (before?.Id && after?.Id && before.Id !== after.Id) {
        updated.push(image);
        lines.push(`${image} : mise à jour disponible et téléchargée`);
      } else {
        lines.push(`${image} : à jour`);
      }
    } catch (e) {
      lines.push(`${image} : erreur (${e.message})`);
    }
  }
  return { count: updated.length, images: updated, log: lines.join("\n") };
}

// Applications natives du Magasin (AMP) : leur mise à jour ne passe pas par apt seul
// (le paquet peut être à jour alors que l'instance ne l'est pas) — on prévient qu'il faut
// la finaliser depuis leur fiche du Magasin. Renvoie des lignes pour le journal de la tâche.
async function checkNativeAppUpdates() {
  const lines = [];
  for (const a of NATIVE_APPS) {
    if (typeof a.updateScript !== "function" || !a.isInstalled()) continue;
    try {
      const r = await a.checkUpdate();
      if (r.available === true) {
        pushNotification({
          key: `native-update:${a.id}`, type: "info", action: { appId: "apps-store", params: { appId: a.id }, label: `Ouvrir ${a.name} dans le Magasin` }, title: `Mise à jour de ${a.name} disponible`,
          message: (r.latest ? `Version ${r.latest}. ` : "") + `À finaliser : Magasin > ${a.name} > Mettre à jour.`,
        });
        lines.push(`${a.name} : mise à jour disponible${r.latest ? " (" + r.latest + ")" : ""} — à finaliser dans le Magasin`);
      } else if (r.available === false) {
        resolveNotification(`native-update:${a.id}`);
        lines.push(`${a.name} : à jour`);
      } else lines.push(`${a.name} : état des mises à jour indéterminé`);
    } catch (e) { lines.push(`${a.name} : vérification impossible (${e.message})`); }
  }
  return lines;
}

// Dispatche l'action réelle d'une tâche système (pas de commande/script
// utilisateur — voir la case "Système" du Planificateur). Chaque branche
// retourne {ok, log} comme runJob/runUpdateProcess pour rester compatible
// avec startScheduledTaskRun ci-dessous.
async function runBuiltinTask(t) {
  if (t.builtinType === "auto-update-os") {
    const sys = await runUpdateProcess(systemUpdateCmd());
    if (sys.ok) resolveNotification("os-updates");
    // la mise à jour du système peut avoir apporté un nouvel ampinstmgr : prévenir si l'instance AMP reste à finaliser
    const native = sys.ok ? await checkNativeAppUpdates() : [];
    return { ok: sys.ok, log: sys.log + (native.length ? "\n\n" + native.join("\n") : "") };
  }
  if (t.builtinType === "auto-update-gravity") {
    const grav = await runUpdateProcess(gravityUpdateCmd());
    if (grav.ok) resolveNotification("gravity-updates");
    return { ok: grav.ok, log: grav.log };
  }
  if (t.builtinType === "auto-update-store-apps") return autoUpdateStoreApps();
  if (t.builtinType === "check-gravity-updates") {
    const r = await checkGravityUpdatesCore();
    if (r.message && r.message.startsWith("Erreur")) return { ok: false, log: r.message };
    if (r.available) {
      const shown = (r.commits || []).slice(0, 3).map(c => c.replace(/^[0-9a-f]+\s+/, "").slice(0, 90));
      pushNotification({
        key: "gravity-updates", type: "info", action: NOTIF_ACTION.updates,
        title: `Mise à jour de GravityOS disponible${r.count > 1 ? ` (${r.count} nouveautés)` : ""}`,
        message: shown.join(" ; ") + (r.count > shown.length ? " …" : "") + ". À installer dans Paramètres > Mises à jour.",
      });
      return { ok: true, log: `${r.count} nouveauté(s) disponible(s) :\n${(r.commits || []).join("\n")}` };
    }
    resolveNotification("gravity-updates");
    return { ok: true, log: `GravityOS est à jour (${r.currentVersion || "version inconnue"}).` };
  }
  if (t.builtinType === "check-os-updates") {
    const r = await checkOsUpdatesCore();
    if (r.count > 0) {
      const names = r.packages.map(l => l.split("/")[0]).slice(0, 8);
      pushNotification({
        key: "os-updates", type: "info", action: NOTIF_ACTION.updates,
        title: `${r.count} mise${r.count > 1 ? "s" : ""} à jour système disponible${r.count > 1 ? "s" : ""}`,
        message: names.join(", ") + (r.count > names.length ? ` et ${r.count - names.length} autre(s)` : "") + ". À installer dans Paramètres > Mises à jour.",
      });
    } else resolveNotification("os-updates");
    const native = await checkNativeAppUpdates();
    return { ok: true, log: (r.count > 0 ? `${r.count} mise(s) à jour disponible(s) :\n${r.packages.join("\n")}` : "Système à jour.") + (native.length ? "\n\n" + native.join("\n") : "") };
  }
  if (t.builtinType === "check-docker-updates") {
    const r = await checkDockerImageUpdates();
    if (r.count > 0) {
      pushNotification({
        type: "info", action: NOTIF_ACTION.docker,
        title: `${r.count} image${r.count > 1 ? "s" : ""} Docker mise${r.count > 1 ? "s" : ""} à jour téléchargée${r.count > 1 ? "s" : ""}`,
        message: r.images.join(", ") + ". Recréez les conteneurs concernés pour les appliquer.",
      });
    }
    return { ok: true, log: (r.count > 0 ? `${r.count} image(s) mise(s) à jour :\n${r.images.join("\n")}\n\n` : "Toutes les images sont à jour.\n\n") + r.log };
  }
  return { ok: false, log: "Type de tâche système inconnu : " + t.builtinType };
}

function startScheduledTaskRun(taskId){
  const tasks = loadScheduledTasks();
  const t = tasks.find(x=>x.id===taskId);
  if (!t || t.status === "running") return;
  t.status = "running";
  saveScheduledTasks(tasks);
  const startedAt = Date.now();
  const finish = (ok, log) => {
    const tasks2 = loadScheduledTasks();
    const t2 = tasks2.find(x=>x.id===taskId);
    if (!t2) return;
    const wasFailing = t2.lastOk === false;
    t2.status = "idle";
    t2.lastRun = new Date().toISOString();
    t2.lastOk = ok;
    // Une seule notification par série d'échecs (sinon une tâche à la minute en
    // enverrait une par minute) ; elle disparaît dès que la tâche réussit.
    if (!ok && !wasFailing) {
      pushNotification({
        key: `task-failed:${taskId}`, type: "error", action: NOTIF_ACTION.scheduling, title: `Échec de la tâche « ${t2.name} »`,
        message: String(log || "").trim().slice(-200) || "Aucun détail dans le journal.",
        emailBody: `La tâche planifiée « ${t2.name} » a échoué. Consultez son journal dans Paramètres > Planification.`,
      });
    } else if (ok) resolveNotification(`task-failed:${taskId}`);
    t2.history = [...(t2.history||[]), { date:t2.lastRun, ok, durationMs: Date.now()-startedAt, log: log.slice(-8000) }].slice(-20);
    saveScheduledTasks(tasks2);
  };
  if (t.kind === "builtin") {
    runBuiltinTask(t).then(({ok, log}) => finish(ok, log)).catch(e => finish(false, String(e?.message || e)));
    return;
  }
  const cmd = t.kind === "script" ? `bash ${sh(t.scriptPath)} 2>&1` : `bash -lc ${sh(t.command)} 2>&1`;
  runJob(cmd, finish);
}
// Vérifie toutes les minutes si une tâche planifiée est due (même mécanisme
// "cron léger" que les tâches de sauvegarde ci-dessus)
setInterval(() => {
  for (const t of loadScheduledTasks()) if (scheduledTaskIsDue(t)) startScheduledTaskRun(t.id);
}, 60000);

function validateScheduledTaskPayload(body){
  const { name, kind, command, scriptPath, scheduleInterval, scheduleTime, weekday, dayOfMonth, intervalMinutes } = body;
  if (!name || !String(name).trim()) throw new Error("Nom requis");
  if (!["command","script"].includes(kind)) throw new Error("Type invalide");
  if (kind === "command" && (!command || !String(command).trim())) throw new Error("Commande requise");
  if (kind === "script") {
    if (!scriptPath || !String(scriptPath).trim()) throw new Error("Chemin du script requis");
    if (!isPathAllowed(scriptPath)) throw new Error("Chemin non autorisé");
  }
  if (!["Quotidien","Hebdomadaire","Mensuel","Personnalisé"].includes(scheduleInterval)) throw new Error("Fréquence invalide");
  if (scheduleInterval !== "Personnalisé" && !/^\d{2}:\d{2}$/.test(scheduleTime)) throw new Error("Heure invalide (HH:MM)");
  if (scheduleInterval === "Hebdomadaire" && !(Number.isInteger(weekday) && weekday>=0 && weekday<=6)) throw new Error("Jour de la semaine invalide");
  if (scheduleInterval === "Mensuel" && !(Number.isInteger(dayOfMonth) && dayOfMonth>=1 && dayOfMonth<=28)) throw new Error("Jour du mois invalide (1-28)");
  if (scheduleInterval === "Personnalisé" && !(parseInt(intervalMinutes,10) >= 1)) throw new Error("Intervalle (minutes) invalide");
}
// Sous-ensemble de validateScheduledTaskPayload pour une tâche système
// (onglet "Système" du Planificateur) : ni commande/script ni suppression
// possibles pour ces tâches intégrées — seules la fréquence et l'activation
// sont modifiables (demande explicite de l'utilisateur).
function validateScheduleFields(body){
  const { scheduleInterval, scheduleTime, weekday, dayOfMonth, intervalMinutes } = body;
  if (!["Quotidien","Hebdomadaire","Mensuel","Personnalisé"].includes(scheduleInterval)) throw new Error("Fréquence invalide");
  if (scheduleInterval !== "Personnalisé" && !/^\d{2}:\d{2}$/.test(scheduleTime)) throw new Error("Heure invalide (HH:MM)");
  if (scheduleInterval === "Hebdomadaire" && !(Number.isInteger(weekday) && weekday>=0 && weekday<=6)) throw new Error("Jour de la semaine invalide");
  if (scheduleInterval === "Mensuel" && !(Number.isInteger(dayOfMonth) && dayOfMonth>=1 && dayOfMonth<=28)) throw new Error("Jour du mois invalide (1-28)");
  if (scheduleInterval === "Personnalisé" && !(parseInt(intervalMinutes,10) >= 1)) throw new Error("Intervalle (minutes) invalide");
}

app.get("/api/scheduled-tasks", auth, (req,res) => res.json(loadScheduledTasks().map(scheduledTaskView)));
app.post("/api/scheduled-tasks", auth, (req,res) => {
  try { validateScheduledTaskPayload(req.body); } catch(e){ return res.status(400).json({error:e.message}); }
  const { name, kind, command, scriptPath, scheduleInterval, scheduleTime, weekday, dayOfMonth, intervalMinutes } = req.body;
  const tasks = loadScheduledTasks();
  tasks.push({
    id: crypto.randomBytes(6).toString("hex"), name: String(name).trim(), kind,
    command: kind === "command" ? command : undefined,
    scriptPath: kind === "script" ? scriptPath : undefined,
    scheduleInterval, scheduleTime: scheduleTime || "02:00",
    weekday: scheduleInterval === "Hebdomadaire" ? weekday : undefined,
    dayOfMonth: scheduleInterval === "Mensuel" ? dayOfMonth : undefined,
    intervalMinutes: scheduleInterval === "Personnalisé" ? parseInt(intervalMinutes,10) : undefined,
    enabled: true, status: "idle", lastRun: null, lastOk: null, history: [],
    createdAt: new Date().toISOString(),
  });
  saveScheduledTasks(tasks);
  res.json({ok:true});
});
app.put("/api/scheduled-tasks/:id", auth, (req,res) => {
  const tasks = loadScheduledTasks();
  const t = tasks.find(x=>x.id===req.params.id);
  if (!t) return res.status(404).json({error:"Tâche introuvable"});
  if (t.status === "running") return res.status(409).json({error:"Impossible de modifier une tâche en cours d'exécution"});
  const { scheduleInterval, scheduleTime, weekday, dayOfMonth, intervalMinutes } = req.body;
  if (t.builtin) {
    // Tâche système : ni type/commande/script ni nom modifiables, seule la
    // fréquence compte — payload volontairement plus restreint que pour une
    // tâche utilisateur.
    try { validateScheduleFields(req.body); } catch(e){ return res.status(400).json({error:e.message}); }
    Object.assign(t, {
      scheduleInterval, scheduleTime: scheduleTime || "02:00",
      weekday: scheduleInterval === "Hebdomadaire" ? weekday : undefined,
      dayOfMonth: scheduleInterval === "Mensuel" ? dayOfMonth : undefined,
      intervalMinutes: scheduleInterval === "Personnalisé" ? parseInt(intervalMinutes,10) : undefined,
    });
    saveScheduledTasks(tasks);
    return res.json({ok:true});
  }
  try { validateScheduledTaskPayload(req.body); } catch(e){ return res.status(400).json({error:e.message}); }
  const { name, kind, command, scriptPath } = req.body;
  Object.assign(t, {
    name: String(name).trim(), kind,
    command: kind === "command" ? command : undefined,
    scriptPath: kind === "script" ? scriptPath : undefined,
    scheduleInterval, scheduleTime: scheduleTime || "02:00",
    weekday: scheduleInterval === "Hebdomadaire" ? weekday : undefined,
    dayOfMonth: scheduleInterval === "Mensuel" ? dayOfMonth : undefined,
    intervalMinutes: scheduleInterval === "Personnalisé" ? parseInt(intervalMinutes,10) : undefined,
  });
  saveScheduledTasks(tasks);
  res.json({ok:true});
});
app.post("/api/scheduled-tasks/:id/enabled", auth, (req,res) => {
  const tasks = loadScheduledTasks();
  const t = tasks.find(x=>x.id===req.params.id);
  if (!t) return res.status(404).json({error:"Tâche introuvable"});
  t.enabled = !!req.body.enabled;
  saveScheduledTasks(tasks);
  res.json({ok:true});
});
app.post("/api/scheduled-tasks/:id/run", auth, (req,res) => {
  const t = loadScheduledTasks().find(x=>x.id===req.params.id);
  if (!t) return res.status(404).json({error:"Tâche introuvable"});
  if (t.status === "running") return res.status(409).json({error:"Cette tâche est déjà en cours"});
  startScheduledTaskRun(t.id);
  res.json({ok:true});
});
app.delete("/api/scheduled-tasks/:id", auth, (req,res) => {
  const tasks = loadScheduledTasks();
  const t = tasks.find(x=>x.id===req.params.id);
  if (!t) return res.status(404).json({error:"Tâche introuvable"});
  if (t.builtin) return res.status(403).json({error:"Cette tâche système ne peut pas être supprimée — désactivez-la plutôt"});
  saveScheduledTasks(tasks.filter(x=>x.id!==req.params.id));
  res.json({ok:true});
});

// Tâches système par défaut, créées une seule fois (si absentes) à chaque
// démarrage — couvre à la fois l'installation initiale et une mise à niveau
// depuis une version de GravityOS antérieure à leur ajout (auto-réparant,
// pas besoin de réinstaller pour les récupérer).
function seedBuiltinScheduledTasks() {
  let tasks = loadScheduledTasks();
  const defaults = [
    // Mises à jour automatiques : trois tâches indépendantes, désactivées par défaut (l'utilisateur les active dans Paramètres > Mises à jour)
    { builtinType: "auto-update-os", name: "Mise à jour automatique (système)", scheduleInterval: "Hebdomadaire", scheduleTime: "02:00", weekday: 1, enabled: false },
    { builtinType: "auto-update-gravity", name: "Mise à jour automatique (interface GravityOS)", scheduleInterval: "Hebdomadaire", scheduleTime: "02:30", weekday: 1, enabled: false },
    { builtinType: "auto-update-store-apps", name: "Mise à jour automatique (applications du Magasin)", scheduleInterval: "Hebdomadaire", scheduleTime: "03:00", weekday: 1, enabled: false },
    { builtinType: "check-os-updates", name: "Vérification des mises à jour (OS)", scheduleInterval: "Personnalisé", intervalMinutes: 360 },
    { builtinType: "check-gravity-updates", name: "Vérification des mises à jour (GravityOS)", scheduleInterval: "Personnalisé", intervalMinutes: 360 },
    { builtinType: "check-docker-updates", name: "Vérification des mises à jour (Docker)", scheduleInterval: "Quotidien", scheduleTime: "03:00" },
  ];
  let changed = false;
  // L'ancienne tâche unique "Mise à jour automatique" (système + interface) est remplacée par les trois ci-dessus
  if (tasks.some(t => t.builtinType === "auto-update")) { tasks = tasks.filter(t => t.builtinType !== "auto-update"); changed = true; }
  for (const def of defaults) {
    if (tasks.some(t => t.builtinType === def.builtinType)) continue;
    tasks.push({
      id: crypto.randomBytes(6).toString("hex"), name: def.name, kind: "builtin", builtin: true, builtinType: def.builtinType,
      scheduleInterval: def.scheduleInterval, scheduleTime: def.scheduleTime, weekday: def.weekday, dayOfMonth: def.dayOfMonth, intervalMinutes: def.intervalMinutes,
      enabled: def.enabled ?? true, status: "idle", lastRun: null, lastOk: null, history: [],
      createdAt: new Date().toISOString(),
    });
    changed = true;
  }
  if (changed) saveScheduledTasks(tasks);
}
seedBuiltinScheduledTasks();

// ══════════════════════════════════════════════════════════════════════════════
//  RÔLES — deux rôles intégrés (Administrateur/Utilisateur, dérivés du groupe
//  réel "sudo") + rôles personnalisés stockés, avec pour chacun une liste de
//  volumes visibles et d'applications accessibles. Purement une couche de
//  configuration : l'authentification de la WebUI reste un identifiant unique
//  partagé (voir /api/auth/login) — il n'y a pas encore de session par
//  utilisateur système pour appliquer ces permissions à l'affichage.
// ══════════════════════════════════════════════════════════════════════════════
const ROLES_FILE = `${CFG}/roles.json`;
const USER_ROLES_FILE = `${CFG}/user-roles.json`;
const BUILTIN_ROLES = [
  { id:"admin", name:"Administrateur", builtin:true, isAdmin:true, volumes:"all", apps:"all" },
  { id:"user",  name:"Utilisateur",    builtin:true, isAdmin:false, volumes:[], apps:[] },
];
function loadRoles(){
  let custom = [];
  try { custom = JSON.parse(fs.readFileSync(ROLES_FILE,"utf8")); } catch {}
  return [...BUILTIN_ROLES.map(r=>{
    const saved = custom.find(c=>c.id===r.id);
    return saved ? { ...r, volumes: saved.volumes ?? r.volumes, apps: saved.apps ?? r.apps } : r;
  }), ...custom.filter(c=>!BUILTIN_ROLES.some(b=>b.id===c.id))];
}
function saveRoles(roles){
  fs.mkdirSync(CFG,{recursive:true});
  // Seuls les champs modifiables des rôles intégrés (volumes/apps) et les
  // rôles personnalisés complets sont persistés — pas les rôles intégrés
  // en entier (id/name/isAdmin restent fixes, définis dans BUILTIN_ROLES)
  const toSave = roles.map(r => BUILTIN_ROLES.some(b=>b.id===r.id) ? { id:r.id, volumes:r.volumes, apps:r.apps } : r);
  fs.writeFileSync(ROLES_FILE, JSON.stringify(toSave,null,2));
}
function loadUserRoles(){ try{ return JSON.parse(fs.readFileSync(USER_ROLES_FILE,"utf8")); } catch{ return {}; } }
function saveUserRoles(m){ fs.mkdirSync(CFG,{recursive:true}); fs.writeFileSync(USER_ROLES_FILE, JSON.stringify(m,null,2)); }

// Rôle effectif d'un utilisateur : l'assignation explicite si elle existe,
// sinon dérivée du groupe réel "sudo" (comportement historique préservé)
async function userRole(username){
  const assigned = loadUserRoles()[username];
  const roles = loadRoles();
  if (assigned && roles.some(r=>r.id===assigned)) return roles.find(r=>r.id===assigned).name;
  try { const {stdout} = await execAsync(`groups ${sh(username)}`); return /\bsudo\b/.test(stdout) ? "Administrateur" : "Utilisateur"; }
  catch { return "Utilisateur"; }
}
async function userRoleId(username){
  const assigned = loadUserRoles()[username];
  if (assigned && loadRoles().some(r=>r.id===assigned)) return assigned;
  try { const {stdout} = await execAsync(`groups ${sh(username)}`); return /\bsudo\b/.test(stdout) ? "admin" : "user"; }
  catch { return "user"; }
}
app.get("/api/roles", auth, async(req,res)=>{
  try {
    const roles = loadRoles();
    const userRoleMap = loadUserRoles();
    const rows = await execAsync("getent passwd | awk -F: '$3>=1000 && $3<65534{print $1}'").catch(()=>({stdout:""}));
    const usernames = rows.stdout.trim().split("\n").filter(Boolean);
    const counts = {};
    for (const u of usernames) { const rid = await userRoleId(u); counts[rid] = (counts[rid]||0)+1; }
    res.json(roles.map(r=>({ ...r, userCount: counts[r.id]||0 })));
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.post("/api/roles", auth, (req,res)=>{
  const { name, volumes, apps } = req.body;
  if (!name || !name.trim()) return res.status(400).json({error:"Nom de rôle requis"});
  const roles = loadRoles();
  const id = name.trim().toLowerCase().replace(/[^a-z0-9]+/g,"-").replace(/^-+|-+$/g,"") || crypto.randomBytes(4).toString("hex");
  if (roles.some(r=>r.id===id)) return res.status(400).json({error:"Un rôle avec ce nom existe déjà"});
  // "settings" reste réservé au rôle Administrateur — jamais accordable à
  // un rôle personnalisé, même via un appel direct de cette API
  const safeApps = (Array.isArray(apps)?apps:[]).filter(a=>a!=="settings");
  roles.push({ id, name:name.trim(), builtin:false, isAdmin:false, volumes: Array.isArray(volumes)?volumes:[], apps: safeApps });
  saveRoles(roles);
  res.json({ok:true, id});
});
app.put("/api/roles/:id", auth, (req,res)=>{
  const roles = loadRoles();
  const role = roles.find(r=>r.id===req.params.id);
  if (!role) return res.status(404).json({error:"Rôle introuvable"});
  if (role.id === "admin") return res.status(400).json({error:"Le rôle Administrateur n'est pas modifiable — il a toujours accès à tout"});
  const { name, volumes, apps } = req.body;
  if (!role.builtin) { if (!name || !name.trim()) return res.status(400).json({error:"Nom de rôle requis"}); role.name = name.trim(); }
  role.volumes = Array.isArray(volumes) ? volumes : role.volumes;
  // "settings" reste réservé au rôle Administrateur (voir POST /api/roles)
  role.apps = Array.isArray(apps) ? apps.filter(a=>a!=="settings") : role.apps;
  saveRoles(roles);
  res.json({ok:true});
});
app.delete("/api/roles/:id", auth, async(req,res)=>{
  const roles = loadRoles();
  const role = roles.find(r=>r.id===req.params.id);
  if (!role) return res.status(404).json({error:"Rôle introuvable"});
  if (role.builtin) return res.status(400).json({error:"Les rôles intégrés ne peuvent pas être supprimés"});
  try {
    const rows = await execAsync("getent passwd | awk -F: '$3>=1000 && $3<65534{print $1}'").catch(()=>({stdout:""}));
    const usernames = rows.stdout.trim().split("\n").filter(Boolean);
    for (const u of usernames) if (await userRoleId(u) === role.id) return res.status(400).json({error:"Ce rôle est encore assigné à au moins un utilisateur"});
    saveRoles(roles.filter(r=>r.id!==role.id));
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Statut réel du compte (verrouillé via `usermod -L`/`passwd -l` ou non)
async function userStatus(username){
  try { const {stdout} = await execAsync(`passwd -S ${sh(username)}`); return /^\S+\s+L\s/.test(stdout.trim()) ? "Désactivé" : "Actif"; }
  catch { return "Actif"; }
}
// Dernière connexion réelle via lastlog (peut être absent sur certains
// systèmes minimaux — dans ce cas on affiche "Inconnu" plutôt qu'inventer)
async function userLastLogin(username){
  try {
    const {stdout} = await execAsync(`lastlog -u ${sh(username)} 2>/dev/null | tail -n +2`);
    const line = stdout.trim();
    if (!line) return "Inconnu";
    if (/\*\*Never logged in\*\*/.test(line)) return "Jamais";
    const parts = line.trim().split(/\s+/);
    return parts.slice(3).join(" ") || "Inconnu";
  } catch { return "Inconnu"; }
}
app.get("/api/users",  auth, async(req,res)=>{
  try{
    const{stdout}=await execAsync("getent passwd | awk -F: '$3>=1000 && $3<65534{print $1\",\"$5\",\"$6}'");
    const rows = stdout.trim().split("\n").filter(Boolean).map(l=>{const[n,g,h]=l.split(",");return{username:n,fullname:g,home:h};});
    const users = await Promise.all(rows.map(async u=>{
      const [role,roleId,status,lastLogin] = await Promise.all([userRole(u.username), userRoleId(u.username), userStatus(u.username), userLastLogin(u.username)]);
      return { ...u, role, roleId, status, lastLogin };
    }));
    res.json(users);
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Applique un rôle (intégré ou personnalisé) à un compte : ajuste le vrai
// groupe "sudo" (seul le rôle Administrateur y donne accès) et persiste
// l'assignation choisie pour les rôles personnalisés / Utilisateur explicite
async function applyRole(username, roleId){
  const role = loadRoles().find(r=>r.id===roleId);
  if (!role) throw new Error("Rôle introuvable");
  if (role.isAdmin) await execAsync(`usermod -aG sudo ${sh(username)}`);
  else await execAsync(`gpasswd -d ${sh(username)} sudo`).catch(()=>{});
  const map = loadUserRoles();
  map[username] = roleId;
  saveUserRoles(map);
}
app.post("/api/users", auth, async(req,res)=>{
  const{username,password,roleId}=req.body;
  if(!username || !/^[a-z_][a-z0-9_-]*$/.test(username)) return res.status(400).json({error:"Nom d'utilisateur invalide"});
  if(!password) return res.status(400).json({error:"Mot de passe requis"});
  const role = loadRoles().find(r=>r.id===(roleId||"user"));
  if (!role) return res.status(400).json({error:"Rôle invalide"});
  try{
    await ensureSharedGroup();
    // Groupe gravity-share : donne accès à Volume 1 (Documents/Images/ISO/
    // Téléchargements), partagé avec tous les autres comptes NAS
    await execAsync(`useradd -m -s /bin/bash -G ${SHARED_GROUP} ${sh(username)}`);
    await execAsync(`echo ${sh(`${username}:${password}`)} | chpasswd`);
    await execAsync(`(echo ${sh(password)}; echo ${sh(password)}) | smbpasswd -a ${sh(username)} -s`).catch(()=>{});
    await applyRole(username, role.id);
    await applySmbAccess(); // le compte Samba vient d'être créé actif : il n'est autorisé que s'il figure dans la liste
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.put("/api/users/:username", auth, async(req,res)=>{
  const { username } = req.params;
  const { password, roleId } = req.body;
  if (!/^[a-z_][a-z0-9_-]*$/.test(username)) return res.status(400).json({error:"Utilisateur invalide"});
  try {
    if (password) {
      await execAsync(`echo ${sh(`${username}:${password}`)} | chpasswd`);
      await execAsync(`(echo ${sh(password)}; echo ${sh(password)}) | smbpasswd -a ${sh(username)} -s`).catch(()=>{});
    }
    if (roleId) await applyRole(username, roleId);
    if (password) { await refreshWebdavAuth(); await applySmbAccess(); }
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});
app.delete("/api/users/:username", auth, async(req,res)=>{
  const { username } = req.params;
  if (!/^[a-z_][a-z0-9_-]*$/.test(username)) return res.status(400).json({error:"Utilisateur invalide"});
  try {
    await execAsync(`smbpasswd -x ${sh(username)}`).catch(()=>{}); // sinon un futur compte du même nom hériterait du compte Samba
    await execAsync(`userdel -r ${sh(username)}`);
    const map = loadUserRoles();
    delete map[username];
    saveUserRoles(map);
    // Un compte supprimé ne doit pas laisser d'autorisation : un futur compte du
    // même nom hériterait de l'accès aux services.
    const access = loadServiceAccess();
    let touched = false;
    for (const svc of Object.keys(access)) if (Array.isArray(access[svc]) && access[svc].includes(username)) { access[svc] = access[svc].filter(u => u !== username); touched = true; }
    if (touched) saveServiceAccess(access);
    await refreshWebdavAuth();
    await applyFtpAccess([username]);
    await syncSharesGroup();
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});
// Change de rôle (intégré ou personnalisé) — conservé en plus de PUT
// /api/users pour le menu rapide rôle/statut de la liste des comptes
app.post("/api/users/:username/role", auth, async(req,res)=>{
  const { username } = req.params;
  const { roleId } = req.body;
  if (!/^[a-z_][a-z0-9_-]*$/.test(username)) return res.status(400).json({error:"Utilisateur invalide"});
  try {
    await applyRole(username, roleId);
    res.json({ok:true});
  } catch(e){ res.status(400).json({error:e.message}); }
});
// Active/désactive un compte via le verrouillage réel du mot de passe
// (passwd -l/-u) — cohérent avec userStatus() qui lit ce même état
app.post("/api/users/:username/status", auth, async(req,res)=>{
  const { username } = req.params;
  const { status } = req.body;
  if (!/^[a-z_][a-z0-9_-]*$/.test(username)) return res.status(400).json({error:"Utilisateur invalide"});
  if (!["Actif","Désactivé"].includes(status)) return res.status(400).json({error:"Statut invalide"});
  try {
    await execAsync(`passwd ${status==="Désactivé"?"-l":"-u"} ${sh(username)}`);
    await refreshWebdavAuth();
    await applySmbAccess(); // Samba ne lit pas le verrouillage Linux
    res.json({ok:true});
  } catch(e){ res.status(500).json({error:e.message}); }
});

// ══════════════════════════════════════════════════════════════════════════════
//  MISES À JOUR
// ══════════════════════════════════════════════════════════════════════════════
let updateLog = [];
let updateRunning = false;

// Séparé de streamUpdate() en deux : ce cœur retourne une Promise résolue à
// la fin du process, utilisée aussi bien par les endpoints HTTP (fire-and-
// forget, réponse immédiate) que par la tâche planifiée système "Mise à jour
// automatique" (qui a besoin d'attendre la fin réelle pour enregistrer un
// historique correct — voir startScheduledTaskRun/runBuiltinTask plus bas).
let updateOk = null;
function runUpdateProcess(cmd) {
  return new Promise((resolve) => {
    updateLog = [];
    updateRunning = true;
    updateOk = null;
    const child = require("child_process").spawn("bash",["-c",cmd],{env:{...process.env,DEBIAN_FRONTEND:"noninteractive",LANG:"C"}});
    child.stdout.on("data",d=>updateLog.push(d.toString()));
    child.stderr.on("data",d=>updateLog.push(d.toString()));
    child.on("close",(code)=>{ updateRunning=false; updateOk = code===0; updateLog.push(code===0 ? "=== DONE ===" : `=== ERREUR (code ${code}) ===`); resolve({ok: code===0, log: updateLog.join("")}); });
  });
}
function streamUpdate(cmd, res) {
  runUpdateProcess(cmd);
  res.json({ok:true, message:"Mise à jour lancée"});
}
// dist-upgrade (pas upgrade) : "apt-get upgrade" refuse silencieusement tout
// paquet qui nécessiterait d'installer une nouvelle dépendance ou d'en
// retirer une ("kept back", sans erreur) — cas très fréquent avec un noyau
// (linux-image-amd64/linux-headers-amd64 tirent une nouvelle version en
// dépendance), donc "Installer la mise à jour" semblait ne rien faire alors
// que la commande réussissait juste sans rien installer (signalé par un
// utilisateur réel bloqué sur les mêmes 2 paquets noyau à chaque vérification).
// - DPkg::Lock::Timeout : attend qu'un autre apt (mise à jour automatique
//   Debian...) libère le verrou au lieu d'échouer aussitôt ;
// - dpkg --configure -a : termine une installation précédente interrompue
//   (ex. service redémarré en plein milieu), qui bloquait toutes les suivantes ;
// - --force-confold/confdef : jamais de question sur un fichier de config ;
// - en cas d'échec, la sortie l'explique (et liste les paquets "hold").
function systemUpdateCmd() {
  const opt = "-o DPkg::Lock::Timeout=300 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold";
  return `{ dpkg --configure -a; apt-get -o DPkg::Lock::Timeout=300 update && apt-get ${opt} dist-upgrade -y; } 2>&1 || { rc=$?; echo "--- Paquets bloqués (hold) :"; apt-mark showhold; exit $rc; }`;
}

// Cœur de la vérification des mises à jour système, réutilisé par l'endpoint
// HTTP et par la tâche planifiée système "Vérification des mises à jour (OS)".
async function checkOsUpdatesCore() {
  // LANG=fr_FR.UTF-8 par défaut sur GravityOS (locale de l'ISO) : sans
  // LC_ALL=C, l'en-tête informatif d'apt ("Listing... Done") s'affiche en
  // français ("Listage... Fait") et n'est plus filtré par le grep -v
  // 'Listing' ci-dessous (qui ne matche que l'anglais) — cette ligne
  // trainait alors dans la liste comme un faux "paquet", comptée dans le
  // total sans jamais correspondre à une vraie mise à jour installable.
  await execAsync("LC_ALL=C apt-get update -qq 2>/dev/null");
  const {stdout} = await execAsync("LC_ALL=C apt list --upgradable 2>/dev/null | grep -v 'Listing' | wc -l");
  const {stdout:pkgs} = await execAsync("LC_ALL=C apt list --upgradable 2>/dev/null | grep -v 'Listing' | head -20");
  const count = parseInt(stdout.trim()) || 0;
  // Paquets "conservés" : apt refuse de les mettre à jour (dist-upgrade
  // simulé) parce que ça obligerait à en supprimer d'autres — ex. une
  // bibliothèque 64 bits dont la version 32 bits (:i386) n'est pas encore
  // publiée. Sans ça, "Installer la mise à jour" semblait ne rien faire.
  let keptBack = [], wouldRemove = [];
  try {
    const { stdout: sim } = await execAsync("LC_ALL=C apt-get -s dist-upgrade 2>/dev/null");
    const m = sim.match(/The following packages have been kept back:\n((?: +.*\n?)+)/);
    if (m) keptBack = m[1].split(/\s+/).filter(Boolean);
    if (keptBack.length) {
      const { stdout: simInstall } = await execAsync(`LC_ALL=C apt-get -s install ${keptBack.map(sh).join(" ")} 2>/dev/null`).catch(() => ({ stdout: "" }));
      const r = simInstall.match(/The following packages will be REMOVED:\n((?: +.*\n?)+)/);
      if (r) wouldRemove = r[1].split(/\s+/).filter(Boolean);
    }
  } catch {}
  return {count, packages: pkgs.trim().split("\n").filter(Boolean), keptBack, wouldRemove};
}
// Vérifier les mises à jour système disponibles
app.get("/api/updates/system/check", auth, async(req,res) => {
  try { res.json(await checkOsUpdatesCore()); } catch(e){ res.status(500).json({error:e.message}); }
});

// Lancer la mise à jour système
app.post("/api/updates/system/start", auth, (req,res) => {
  streamUpdate(systemUpdateCmd(), res);
});

// Vérifier les mises à jour GravityOS (via git)
// Extrait en fonction pour être partagé avec la tâche planifiée « Vérification des
// mises à jour (GravityOS) » ; renvoie exactement ce que la route renvoyait.
async function checkGravityUpdatesCore() {
  try {
    const isGit = fs.existsSync("/opt/gravity/.git");
    if(!isGit) return {available:true, message:"Repo non initialisé — cliquez Mettre à jour", count:1, commits:["Premier déploiement depuis git"]};
    // Fix ownership
    await execAsync("git config --global --add safe.directory /opt/gravity 2>/dev/null").catch(()=>{});
    await execAsync("git -C /opt/gravity fetch origin main 2>/dev/null");
    // Branche fixe "main" (cohérent avec /api/updates/gravity/start qui fait
    // désormais un reset --hard sur origin/main, pas de détection de branche)
    const {stdout} = await execAsync(`git -C /opt/gravity log HEAD..origin/main --oneline 2>/dev/null`).catch(()=>({stdout:""}));
    const commits = stdout.trim().split("\n").filter(Boolean);
    // Affiché "Version actuelle : X.Y — il y a ...". Le numéro de version
    // vient d'un fichier VERSION à la racine du dépôt (pas encore
    // incrémenté automatiquement — mis à jour manuellement pour l'instant,
    // demande explicite de l'utilisateur) plutôt que du hash/message de
    // commit affichés jusqu'ici, trop techniques pour cet écran.
    const {stdout:relTime} = await execAsync("git -C /opt/gravity log -1 --format='%cr' 2>/dev/null").catch(()=>({stdout:""}));
    let version = "?";
    try { version = fs.readFileSync("/opt/gravity/VERSION", "utf8").trim(); } catch {}
    const currentVersion = `${version} — ${relTime.trim()}`;
    return {available: commits.length>0, commits, count: commits.length, currentVersion};
  } catch(e){ return {available:false, message:"Erreur: "+e.message}; }
}
app.get("/api/updates/gravity/check", auth, async(req,res) => res.json(await checkGravityUpdatesCore()));
// Après une mise à jour (qui redémarre ce service), la notification « mise à jour
// disponible » n'a plus lieu d'être : on la retire sans attendre la prochaine vérification.
setTimeout(() => {
  checkGravityUpdatesCore().then(r => { if (!r.available && !r.message) resolveNotification("gravity-updates"); }).catch(() => {});
}, 45000).unref();

// Extrait en fonction (au lieu d'inline dans le handler) pour être réutilisé
// par la tâche planifiée système "Mise à jour automatique".
function gravityUpdateCmd() {
  const REPO = "https://github.com/sy-per/gravityos-webui.git";
  return `
    echo "=== GravityOS WebUI Update ==="
    echo "Date: $(date)"

    # Fix ownership pour git
    git config --global --add safe.directory /opt/gravity

    cd /opt/gravity

    if [ ! -d ".git" ]; then
      echo "Clonage initial..."
      cd /tmp
      git clone ${REPO} gravity-webui-tmp
      cp -r gravity-webui-tmp/. /opt/gravity/
      rm -rf gravity-webui-tmp
      cd /opt/gravity
      git config --global --add safe.directory /opt/gravity
    else
      echo "Mise a jour..."
      git config --global --add safe.directory /opt/gravity
      # /opt/gravity n'a jamais de commits locaux légitimes (c'est un
      # déploiement, pas un dépôt de dev) : fetch + reset --hard converge
      # TOUJOURS vers origin/main, peu importe l'état local (HEAD détaché,
      # branche locale bizarre, modifications non commitées...). L'ancienne
      # méthode (détection de branche via "git remote show origin" + "git
      # pull") pouvait échouer silencieusement (script sans "set -e") et
      # laisser le dépôt bloqué indéfiniment derrière origin, avec "Vérifier"
      # signalant sans cesse les mêmes commits disponibles après coup.
      if ! git fetch origin main 2>&1; then
        echo "ERREUR: impossible de contacter GitHub (fetch échoué)"
      elif ! git reset --hard origin/main 2>&1; then
        echo "ERREUR: git reset --hard a échoué"
      else
        echo "Dépôt synchronisé sur origin/main : $(git log -1 --format='%h %s')"
      fi
    fi

    echo ""
    echo "=== Correctifs système ==="
    # "Mettre à jour" ne fait que du git pull sur le code WebUI — ça ne livre
    # jamais les correctifs au niveau OS (paquets, pare-feu, config système)
    # qui, eux, ne sont normalement appliqués qu'au build d'une nouvelle ISO.
    # Un NAS déjà installé qui ne fait que cliquer "Mettre à jour" ne les
    # recevait donc jamais. Chaque correctif OS ajouté ici doit être
    # idempotent (sûr à relancer à chaque mise à jour, même déjà appliqué).

    # AppArmor requis par Docker (kernel Debian l'a activé, mais le paquet
    # fournissant apparmor_parser n'était pas installé avant le 2026-08-11)
    if ! command -v apparmor_parser &>/dev/null; then
      echo "Installation d'AppArmor (requis par Docker)..."
      apt-get update -qq 2>&1 | tail -2
      apt-get install -y apparmor 2>&1 | tail -3
      systemctl restart docker 2>/dev/null || true
      echo "AppArmor installé ✓"
    fi

    # smbclient requis pour les sauvegardes SMB distantes (absent avant le 2026-08-09)
    if ! command -v smbclient &>/dev/null; then
      echo "Installation de smbclient (requis pour les sauvegardes SMB distantes)..."
      apt-get install -y smbclient 2>&1 | tail -3
    fi

    # smartmontools requis pour l'état S.M.A.R.T. des disques (onglet
    # Stockage > Disque) — déjà dans la liste de paquets de l'ISO, ce
    # correctif ne sert qu'aux NAS déjà installés avant son ajout
    if ! command -v smartctl &>/dev/null; then
      echo "Installation de smartmontools (requis pour l'état S.M.A.R.T. des disques)..."
      apt-get install -y smartmontools 2>&1 | tail -3
    fi

    # network-manager requis pour la config des interfaces réseau (onglet
    # Paramètres > Réseau) — déjà dans la liste de paquets de l'ISO, ce
    # correctif ne sert qu'aux NAS déjà installés avant son ajout
    if ! command -v nmcli &>/dev/null; then
      echo "Installation de network-manager (requis pour la configuration réseau)..."
      apt-get install -y network-manager 2>&1 | tail -3
      systemctl enable --now NetworkManager 2>/dev/null || true
    fi

    # needrestart : détecte les mises à jour qui exigent un redémarrage (noyau,
    # microcode, bibliothèques) — utilisé par Mises à jour > Redémarrage.
    # Déjà dans la liste de paquets de l'ISO, ce correctif ne sert qu'aux NAS
    # déjà installés. Config en mode "liste seulement" : jamais de
    # redémarrage automatique de services (docker, libvirt...) pendant une mise à jour.
    if ! command -v needrestart &>/dev/null; then
      echo "Installation de needrestart (détection des redémarrages nécessaires)..."
      apt-get install -y --no-install-recommends needrestart 2>&1 | tail -3
    fi
    mkdir -p /etc/needrestart/conf.d
    printf '%s\n' '$nrconf{restart} = "l";' > /etc/needrestart/conf.d/gravity.conf
    # nginx + certbot requis pour le Proxy inversé (onglet Paramètres >
    # Réseau > Proxy inversé) — déjà dans la liste de paquets de l'ISO, ce
    # correctif ne sert qu'aux NAS déjà installés avant son ajout
    if ! command -v nginx &>/dev/null; then
      echo "Installation de nginx + certbot (requis pour le proxy inversé)..."
      apt-get install -y nginx certbot python3-certbot-nginx 2>&1 | tail -3
      mkdir -p /etc/nginx/sites-enabled /etc/nginx/sites-available
      rm -f /etc/nginx/sites-enabled/default
      systemctl enable --now nginx 2>/dev/null || true
      ufw allow 80/tcp  2>/dev/null || true
      ufw allow 443/tcp 2>/dev/null || true
    fi

    # WebUI : Node écoute en boucle locale (127.0.0.1:4000) et nginx est la
    # seule porte (port 80) : le bloc "default_server" qui proxyait tout vers
    # Node est remplacé par l'inclusion de gravity-default.d (WebUI en interne,
    # accès externe réglable dans Paramètres > Proxy inversé). Idempotent.
    # Le port reste 4000 : un essai en 5000 est entré en collision avec un
    # conteneur utilisateur (Frigate) — on remet 4000 si le service y était passé.
    if grep -q 'GRAVITY_PORT=5000' /etc/systemd/system/gravity-webui.service 2>/dev/null; then
      sed -i 's/^Environment=GRAVITY_PORT=5000/Environment=GRAVITY_PORT=4000/' /etc/systemd/system/gravity-webui.service
      systemctl daemon-reload
      echo "WebUI : port 5000 -> 4000 ✓"
    fi
    ufw delete allow 4000/tcp 2>/dev/null || true
    if command -v nginx &>/dev/null; then
      mkdir -p /etc/nginx/gravity-default.d
      if [ ! -f /etc/nginx/gravity-default.d/default.conf ]; then
        cat > /etc/nginx/gravity-default.d/default.conf <<'GRAVDEFAULT'
geo $gravity_lan {
    default 0;
    127.0.0.0/8 1;
    10.0.0.0/8 1;
    172.16.0.0/12 1;
    192.168.0.0/16 1;
    169.254.0.0/16 1;
    100.64.0.0/10 1;
    ::1/128 1;
    fc00::/7 1;
    fe80::/10 1;
}
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;
    location / {
        if ($gravity_lan = 0) { return 444; }
        proxy_pass http://127.0.0.1:4000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 3600;
    }
}
server {
    listen 443 ssl default_server;
    listen [::]:443 ssl default_server;
    server_name _;
    ssl_reject_handshake on;
}
GRAVDEFAULT
      fi
      if grep -q 'proxy TOUT vers Node' /etc/nginx/nginx.conf 2>/dev/null; then
        cp /etc/nginx/nginx.conf /etc/nginx/nginx.conf.gravity-bak
        awk '/proxy TOUT vers Node/{skip=1; print "    include /etc/nginx/gravity-default.d/*.conf;"; print ""; next} /Vhosts proxy personnalis/{skip=0} !skip{print}' /etc/nginx/nginx.conf.gravity-bak > /etc/nginx/nginx.conf
        if nginx -t 2>/dev/null; then
          systemctl reload nginx 2>/dev/null || true
          echo "Nginx : WebUI sur le port 80 en interne, accès externe réglable (Paramètres > Proxy inversé) ✓"
        else
          cp /etc/nginx/nginx.conf.gravity-bak /etc/nginx/nginx.conf
          echo "Nginx : configuration invalide, ancienne configuration restaurée"
        fi
      fi
    fi

    # openssh-server requis par l'onglet Paramètres > Terminal (activation
    # SSH + port) — déjà dans la liste de paquets de l'ISO, ce correctif ne
    # sert qu'aux NAS déjà installés avant son ajout. Volontairement PAS
    # activé automatiquement (systemctl enable --now) : SSH doit rester
    # désactivé par défaut, à activer soi-même via Paramètres > Terminal.
    if ! command -v sshd &>/dev/null; then
      echo "Installation d'openssh-server (requis pour l'onglet Terminal, désactivé par défaut)..."
      apt-get install -y openssh-server 2>&1 | tail -3
      systemctl disable --now ssh 2>/dev/null || true
      for r in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 fc00::/7 fe80::/10; do ufw allow from $r to any port 22 proto tcp 2>/dev/null || true; done
    fi

    # pam_shells (config PAM par défaut de vsftpd) rejette toute connexion FTP
    # dont le shell n'est pas listé dans /etc/shells — requis pour les comptes
    # FTP créés en /usr/sbin/nologin depuis Paramètres > Services
    grep -qxF "/usr/sbin/nologin" /etc/shells || echo "/usr/sbin/nologin" >> /etc/shells

    # rclone (WebDAV) + minidlna (DLNA) requis par l'onglet Paramètres >
    # Services — déjà dans la liste de paquets de l'ISO, ce correctif ne sert
    # qu'aux NAS déjà installés avant leur ajout. Volontairement PAS activés
    # automatiquement : désactivés par défaut, à activer depuis la WebUI.
    if ! command -v rclone &>/dev/null; then
      echo "Installation de rclone (requis pour le WebDAV, désactivé par défaut)..."
      apt-get install -y rclone 2>&1 | tail -3
      mkdir -p /etc/gravity
      cat > /etc/systemd/system/gravity-webdav.service <<'WEBDAVUNIT'
[Unit]
Description=GravityOS WebDAV (rclone)
After=network.target
ConditionPathExists=/opt/gravity/webdav-auth.js

[Service]
ExecStart=/usr/bin/rclone serve webdav --addr :8081 --auth-proxy /opt/gravity/webdav-auth.js --vfs-cache-mode writes
Restart=on-failure

[Install]
WantedBy=multi-user.target
WEBDAVUNIT
      systemctl daemon-reload
      systemctl disable gravity-webdav 2>/dev/null || true
      for r in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10; do ufw allow from $r to any port 8081 proto tcp 2>/dev/null || true; done
    fi
    # Unité WebDAV, liste d'accès et pare-feu (port 8081 limité au réseau local) :
    # remis à jour par le service lui-même à son démarrage (ensureWebdavService).
    if ! command -v minidlnad &>/dev/null; then
      echo "Installation de minidlna (requis pour le DLNA, désactivé par défaut)..."
      apt-get install -y minidlna 2>&1 | tail -3
      sed -i "s|^media_dir=.*|media_dir=/srv/shares|" /etc/minidlna.conf 2>/dev/null || echo "media_dir=/srv/shares" >> /etc/minidlna.conf
      sed -i "s|^friendly_name=.*|friendly_name=GravityOS|" /etc/minidlna.conf 2>/dev/null || echo "friendly_name=GravityOS" >> /etc/minidlna.conf
      systemctl disable --now minidlna 2>/dev/null || true
      for r in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 fc00::/7 fe80::/10; do
        ufw allow from $r to any port 8200 proto tcp 2>/dev/null || true
        ufw allow from $r to any port 1900 proto udp 2>/dev/null || true
      done
    fi

    # systemd-timesyncd requis par l'onglet Options régional > Service NTP
    # — pas inclus par défaut dans debootstrap (paquet séparé de systemd
    # depuis Debian buster), ce correctif ne sert qu'aux NAS déjà installés
    # avant son ajout à l'ISO
    if [ ! -e /lib/systemd/systemd-timesyncd ] && [ ! -e /usr/lib/systemd/systemd-timesyncd ]; then
      echo "Installation de systemd-timesyncd (requis pour le service NTP)..."
      apt-get install -y systemd-timesyncd 2>&1 | tail -3
      systemctl enable --now systemd-timesyncd 2>/dev/null || true
    fi

    # Module tun requis par le réseau virtuel "default" de libvirt (bridge
    # virbr0 + interfaces TAP des VM) — sans lui, toute VM branchée sur ce
    # réseau échouait au démarrage ("Unable to open /dev/net/tun, is tun
    # module loaded?"), signalé par un utilisateur réel. Chargé tout de
    # suite (utile immédiatement, pas juste au prochain redémarrage) et
    # persisté pour survivre aux redémarrages suivants.
    if [ ! -e /dev/net/tun ]; then
      echo "Chargement du module tun (requis pour le réseau virtuel des VM)..."
      # Pas de "2>/dev/null || true" ici : un modprobe qui échoue vraiment
      # (module absent du noyau, /lib/modules désynchronisé...) doit
      # apparaître dans ce journal au lieu d'être avalé en silence — sinon
      # "Mettre à jour" prétend avoir réussi alors que /dev/net/tun manque
      # toujours, symptôme observé chez un utilisateur réel malgré ce
      # correctif déjà appliqué une première fois.
      modprobe tun
      ls -la /dev/net/tun 2>&1 || echo "ATTENTION: /dev/net/tun toujours absent après modprobe — voir dmesg"
    fi
    [ -f /etc/modules-load.d/gravity-tun.conf ] || echo "tun" > /etc/modules-load.d/gravity-tun.conf

    # Volume 1 partagé (Documents/Images/ISO/Téléchargements) — avant le
    # 2026-08-23, ces dossiers vivaient dans le /home Linux de l'admin,
    # invisibles/non partagés pour les autres comptes NAS. Migration
    # idempotente : groupe gravity-share créé, tous les comptes NAS (uid
    # >= 1000, hors comptes système) y sont ajoutés, et l'ancien contenu du
    # home est déplacé vers /srv/volumes/volume1 puis remplacé par un lien
    # symbolique (pour que tout chemin absolu déjà utilisé ailleurs, ex.
    # une VM référençant un ancien ~/ISO/xxx.iso, continue de fonctionner).
    groupadd -f gravity-share
    for u in $(getent passwd | awk -F: '$3>=1000 && $3<60000 {print $1}'); do
      usermod -aG gravity-share "$u" 2>/dev/null || true
    done
    NEW_VOL1=/srv/volumes/volume1
    mkdir -p "$NEW_VOL1"
    ADMIN_USER=$(head -1 /etc/gravity/credentials 2>/dev/null)
    if [ -n "$ADMIN_USER" ]; then
      OLD_HOME="/home/$ADMIN_USER"
      for d in Documents Images "Téléchargements" ISO; do
        OLD="$OLD_HOME/$d"
        NEW="$NEW_VOL1/$d"
        if [ -d "$OLD" ] && [ ! -L "$OLD" ]; then
          mkdir -p "$NEW"
          rsync -a "$OLD"/ "$NEW"/ 2>/dev/null || cp -a "$OLD"/. "$NEW"/ 2>/dev/null || true
          rm -rf "$OLD"
          ln -s "$NEW" "$OLD"
        fi
      done
    fi
    chgrp -R gravity-share "$NEW_VOL1" 2>/dev/null || true
    chmod -R 2775 "$NEW_VOL1" 2>/dev/null || true

    # Ports UDP de découverte réseau (NetBIOS + WS-Discovery) — ufw n'ouvrait
    # que du TCP avant le 2026-08-11, rendant le NAS invisible dans "Réseau"
    # Windows malgré une connexion directe fonctionnelle
    # (réseau local seulement : le service remet ces règles à jour à son démarrage)
    for r in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 100.64.0.0/10 fc00::/7 fe80::/10; do
      for p in 137 138 3702; do ufw allow from $r to any port $p proto udp 2>/dev/null || true; done
      ufw allow from $r to any port 5357 proto tcp 2>/dev/null || true
    done

    # Terminal web shellinabox (port 4200) : DÉSACTIVÉ. Configuré en connexion
    # automatique (-s /:UID:GID:HOME:/bin/bash), il donnait un shell admin
    # (groupes sudo + docker) sans aucun mot de passe à tout appareil du
    # réseau. La WebUI a son propre terminal, authentifié (WebSocket /terminal).
    # Idempotent : retire aussi l'ancien script qui le reconfigurait.
    if [ -f /etc/default/shellinabox ]; then
      sed -i 's|^SHELLINABOX_ARGS=.*|SHELLINABOX_ARGS="--no-beep --disable-ssl"|' /etc/default/shellinabox
    fi
    systemctl disable --now shellinabox 2>/dev/null || true
    ufw delete allow 4200/tcp 2>/dev/null || true
    cat > /usr/local/bin/gravity-configure-terminal <<'TERMCFG'
#!/usr/bin/env bash
# Terminal web shellinabox désactivé (voir Paramètres > Terminal pour SSH) :
# ce script ne réactive plus jamais de shell sans mot de passe.
systemctl disable --now shellinabox 2>/dev/null || true
exit 0
TERMCFG
    chmod +x /usr/local/bin/gravity-configure-terminal
    echo "Terminal web sans identification (port 4200) désactivé ✓"

    # noVNC requis pour la console VM (fichiers statiques du paquet Debian). Le
    # pont VNC est intégré à la WebUI (WebSocket authentifié) : plus de
    # websockify ni de ports 6900-6999 ouverts à tout le réseau.
    if [ ! -d /usr/share/novnc ]; then
      echo "Installation de noVNC (console VM temps réel)..."
      apt-get update -qq 2>&1 | tail -2
      apt-get install -y novnc 2>&1 | tail -3
    fi
    pkill -x websockify 2>/dev/null || true
    ufw delete allow 6900:6999/tcp 2>/dev/null || true

    # Filet de sécurité pour les volumes/pools définis dans /etc/fstab qui
    # ne se remontent pas tout seuls au démarrage — race de timing connue
    # avec un disque NVMe/SATA non encore prêt au moment où le générateur
    # systemd tente le montage initial (nofail l'ignore alors sans réessayer
    # ensuite). "mount -a" manuel réussit toujours dans ce cas (confirmé par
    # un utilisateur réel : volume disparu après plusieurs mises à jour/
    # redémarrages malgré un fstab et un systemd à jour) — ce service le
    # relance automatiquement une fois les systèmes de fichiers locaux prêts.
    cat > /etc/systemd/system/gravity-mount-retry.service <<'MOUNTRETRY'
[Unit]
Description=GravityOS - remonte les volumes non montés au démarrage (repli de sécurité)
After=local-fs.target
Before=gravity-webui.service

[Service]
Type=oneshot
ExecStart=/bin/mount -a
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
MOUNTRETRY
    command -v setfacl >/dev/null 2>&1 || apt-get install -y acl 2>&1 | tail -2
    # PrivateTmp = espace de montage propre au service : un disque monté depuis la WebUI disparaissait à chaque redémarrage
    sed -i '/^PrivateTmp=yes/d' /etc/systemd/system/gravity-webui.service 2>/dev/null || true
    chmod 644 /etc/systemd/system/gravity-*.service /etc/systemd/system/getty@tty1.service.d/override.conf 2>/dev/null || true
    systemctl daemon-reload
    systemctl enable gravity-mount-retry.service 2>&1 | tail -2
    systemctl start gravity-mount-retry.service 2>&1 | tail -2

    echo "Correctifs système appliqués ✓"

    echo ""
    echo "Dependances npm..."
    npm install --ignore-scripts --omit=optional 2>&1 | tail -3

    echo "Installation node-pty (terminal)..."
    if [ ! -d node_modules/node-pty ]; then
      apt-get install -y --no-install-recommends build-essential python3 2>/dev/null | tail -2 || true
      npm install node-pty 2>&1 | tail -3 && echo "node-pty OK" || echo "node-pty en mode degrade"
    else
      echo "node-pty deja installe"
    fi

    echo ""
    echo "=== GravityOS mis a jour! ==="
    git log -1 --format='Version: %h - %s (%cr)' 2>/dev/null || true

    # Redemarrage differe et decouple du cgroup courant : "systemctl restart
    # gravity-webui" tue tout le cgroup du service (KillMode par defaut =
    # control-group), qui contient CE script (spawn() par le node de
    # gravity-webui.service) — l'executer directement ici tuait le script
    # avant qu'il ait fini d'ecrire "=== DONE ===", ET coupait node pendant
    # RestartSec=5s pile pendant que le frontend interrogeait /api/updates/log
    # (d'ou le "Bad Gateway" au clic sur Installer). systemd-run cree un
    # transient unit hors du cgroup de gravity-webui : le redemarrage reel
    # n'a lieu que 3s plus tard, une fois ce script (et son "DONE") termines
    # normalement et lus par le frontend.
    # --unit doit etre unique a chaque appel (PID + timestamp) : un nom fixe
    # entre en collision si deux mises a jour se suivent de pres (le
    # transient unit precedent n'a pas encore ete nettoye par systemd), ce
    # qui fait echouer systemd-run et retombe sur le fallback direct —
    # exactement le bug qu'on cherche a eviter. Bug decouvert en relancant
    # une deuxieme mise a jour juste apres la premiere en test reel.
    echo ""
    echo "Redemarrage du service dans quelques secondes..."
    systemd-run --on-active=3 --unit="gravity-webui-restart-$$-$(date +%s)" --description="Redemarrage differe apres mise a jour" /usr/bin/systemctl restart gravity-webui 2>/dev/null \
      || systemctl restart gravity-webui 2>/dev/null || true
  `;
}
app.post("/api/updates/gravity/start", auth, (req,res) => {
  streamUpdate(gravityUpdateCmd(), res);
});

// Lire les logs de mise à jour en cours
app.get("/api/updates/log", auth, (req,res) => {
  res.json({log: updateLog.join(""), running: updateRunning, success: updateOk});
});;

// Route de diagnostic terminal
app.get("/api/terminal/test", auth, (req,res) => {
  let pty = null; try { pty = require("node-pty"); } catch(e) {}
  res.json({ nodeVersion:process.version, ptyAvailable:!!pty, pid:process.pid });
});

// ══════════════════════════════════════════════════════════════════════════════
//  HOME ASSISTANT / MQTT — publication des informations du NAS + découverte automatique
// ══════════════════════════════════════════════════════════════════════════════
// Réglages dans Paramètres > Home Assistant ; identifiants stockés dans /etc/gravity/mqtt.json (jamais dans le dépôt,
// qui est public). Toute la logique est dans ha-mqtt.js / mqtt-lite.js : si ces fichiers manquent ou plantent, le reste de
// la WebUI continue de fonctionner (les routes répondent alors 503).
const haExitedCache = new Map(); // conteneur terminé (code 0) → est-ce une tâche d'initialisation ?
let haMqtt = null;
try {
  let haVersion = "";
  try { haVersion = require("./package.json").version || ""; } catch {}
  haMqtt = require("./ha-mqtt.js").create({
    cfgDir: CFG,
    version: haVersion,
    helpers: {
      si,
      getVolumesList,
      raidNames: raidNameMap,
      // Stacks (projets Compose) et conteneurs autonomes avec leur état. Une stack dont certains conteneurs sont arrêtés est
      // « dégradé ». Un conteneur terminé normalement (code 0) sans politique de redémarrage est une tâche d'initialisation
      // (ex. un « setup » de stack), pas une panne : il n'est pas compté.
      listStacks: async () => {
        if (!docker) return [];
        const cs = await docker.listContainers({ all: true });
        const managed = new Map(allStacks().map(s => [s.name.toLowerCase(), s.name]));
        const catalog = new Map(loadStoreCatalog().map(a => ["store-" + a.id, a.name]));
        const groups = new Map();
        for (const c of cs) {
          const project = c.Labels?.["com.docker.compose.project"];
          const key = project ? "p:" + project.toLowerCase() : "c:" + c.Id;
          if (!groups.has(key)) groups.set(key, { project, list: [] });
          groups.get(key).list.push(c);
        }
        const out = [];
        for (const g of groups.values()) {
          let running = 0, total = 0, restarting = 0;
          for (const c of g.list) {
            if (c.State === "running") { running++; total++; continue; }
            if (c.State === "restarting") { restarting++; total++; continue; }
            if (/^Exited \(0\)/.test(c.Status || "")) {
              const ck = c.Id + c.Status;
              if (!haExitedCache.has(ck)) {
                const info = await docker.getContainer(c.Id).inspect().catch(() => null);
                const policy = info?.HostConfig?.RestartPolicy?.Name;
                haExitedCache.set(ck, !policy || policy === "no");
                if (haExitedCache.size > 500) haExitedCache.clear();
              }
              if (haExitedCache.get(ck)) continue;
            }
            total++;
          }
          const state = running === 0 && restarting === 0 ? "arrêté" : running === total ? "en marche" : "dégradé";
          if (g.project) {
            const dirName = managed.get(g.project.toLowerCase());
            out.push({ kind: "stack", label: catalog.get(g.project) || g.project, state, running, total, ref: dirName ? { type: "compose", name: dirName } : null });
          } else {
            const c = g.list[0];
            out.push({ kind: "container", label: c.Names[0]?.replace("/", "") || c.Id.slice(0, 12), state, running, total, ref: { type: "container", id: c.Id } });
          }
        }
        return out;
      },
      // Mêmes commandes que les boutons Démarrer / Arrêter de l'application Docker (stack : compose up -d / stop)
      stackAction: async (ref, action) => {
        if (!ref) throw new Error("élément non commandable");
        if (ref.type === "container") {
          const c = docker.getContainer(ref.id);
          try { if (action === "start") await c.start(); else await c.stop(); } catch (e) { if (e.statusCode !== 304) throw e; }
          return;
        }
        const dir = stackDir(ref.name);
        if (!fs.existsSync(path.join(dir, "docker-compose.yml"))) throw new Error("stack introuvable");
        const cmd = action === "start" ? composeUpCmd(dir, "up -d", retagPinnedImagesForDir(dir)) : `cd ${sh(dir)} && ${composeCmd()} stop 2>&1`;
        await execLimited(cmd, 10 * 60 * 1000);
      },
      listVms: async () => {
        if (isLive()) return [];
        const raw = await virsh("list --all");
        return raw.split("\n").slice(2).filter(Boolean).map(l => { const p = l.trim().split(/\s{2,}/); return { name: p[1], state: p[2] }; }).filter(v => v.name);
      },
      // Mêmes commandes que l'application Machines virtuelles : démarrer (ou reprendre si en pause) / arrêt propre (ACPI)
      vmAction: async (name, action, state) => {
        if (action === "start") await virsh(`${/paused|pmsuspended/i.test(state || "") ? "resume" : "start"} ${sh(name)}`);
        else await virsh(`shutdown ${sh(name)}`);
      },
      // Disques physiques (hors zram/loop/CD…) et leur état SMART — sans réveiller un disque en veille (-n standby)
      listDisks: async () => (await lsblkTree())
        .filter(d => d.type === "disk" && !/^(zram|loop|ram|sr|fd|nbd)/.test(d.name))
        .map(d => ({ name: d.name, path: d.path || ("/dev/" + d.name), model: (d.model || "").trim() })),
      diskSmart: async (devPath) => {
        if (!(await hasSmartctl())) return { health: "unknown", temp: null };
        let stdout = "";
        try { ({ stdout } = await execLimited(`smartctl -n standby -H -A -j ${sh(devPath)} 2>/dev/null`, 20000)); }
        catch (e) { stdout = e.stdout || ""; }
        let j = null;
        try { j = JSON.parse(stdout); } catch {}
        if (!j || j.smart_status === undefined) return /standby/i.test(stdout) ? { standby: true } : { health: "unknown", temp: null };
        const passed = j.smart_status.passed;
        return { health: passed === true ? "ok" : passed === false ? "failed" : "unknown", temp: j.temperature?.current > 0 ? j.temperature.current : null }; // 0 = disque virtuel sans capteur
      },
      // Lecture seule du cache apt (le « apt-get update » est fait par la tâche planifiée de vérification) : rien de lourd ici
      countUpgradable: async () => {
        const { stdout } = await execLimited(`LC_ALL=C apt list --upgradable 2>/dev/null | grep -c '\\[upgradable' || true`, 30000);
        return parseInt(stdout.trim(), 10) || 0;
      },
      countStoreUpdates: async () => (await getStoreAppUpdatesCached(false)).apps.filter(a => a.status === "update").length,
    },
  });
} catch (e) { console.error("Home Assistant / MQTT indisponible (le reste de la WebUI continue) :", e.message); }
const haUnavailable = (res) => res.status(503).json({ error: "Le module Home Assistant (MQTT) n'a pas pu être chargé sur ce système." });
app.get("/api/mqtt", auth, (req, res) => {
  if (!haMqtt) return haUnavailable(res);
  res.json({ config: haMqtt.getConfig(), status: haMqtt.getStatus() });
});
app.put("/api/mqtt", auth, (req, res) => {
  if (!haMqtt) return haUnavailable(res);
  try { res.json({ config: haMqtt.saveConfig(req.body), status: haMqtt.getStatus() }); }
  catch (e) { res.status(400).json({ error: e.message }); }
});
app.post("/api/mqtt/test", auth, async (req, res) => {
  if (!haMqtt) return haUnavailable(res);
  try { res.json(await haMqtt.testConnection(req.body)); }
  catch { res.json({ ok: false, message: "Test impossible" }); }
});
app.post("/api/mqtt/refresh", auth, async (req, res) => {
  if (!haMqtt) return haUnavailable(res);
  try { res.json({ ok: await haMqtt.refreshNow(), status: haMqtt.getStatus() }); }
  catch { res.json({ ok: false, status: haMqtt.getStatus() }); }
});
// Démarrage différé : on laisse le serveur finir de démarrer avant de relever les disques, Docker, etc.
if (haMqtt) setTimeout(() => { try { haMqtt.start(); } catch (e) { console.error("Démarrage MQTT :", e.message); } }, 8000).unref();

// La WebUI n'écoute qu'en boucle locale : seule la porte nginx (port 80)
// est exposée, ce qui garantit que le réglage "Accès externe" ne peut pas
// être contourné par un port direct. Port 4000 (historique) : un autre
// numéro comme 5000 est vite pris par un conteneur de l'utilisateur
// (Frigate, par exemple) — nginx aurait alors proxifié ce conteneur.
const PORT = process.env.GRAVITY_PORT || 4000;
server.listen(PORT, "127.0.0.1", () => console.log(`\n  GravityOS WebUI v2 — http://127.0.0.1:${PORT} (via nginx, port 80)\n`));
// NAS déjà installés : les identifiants d'usine gravity/gravity ne doivent plus ouvrir aucun service
if (!getCreds().valid) console.error("Identifiants WebUI illisibles ou absents (/etc/gravity/credentials) : aucun compte n'est accepté. Le service doit tourner en root.");
migrateAccountsAtStartup();
hardenSshRootLogin();
securePrivateFiles();
ensureDockerFirewall();
