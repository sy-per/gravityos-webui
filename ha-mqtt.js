"use strict";
// Publication des informations de GravityOS vers un broker MQTT (celui de Home Assistant, ou un autre) avec la
// découverte automatique de Home Assistant (MQTT discovery).
//
// SÉCURITÉ : le dépôt gravityos-webui est PUBLIC. Ni l'adresse du broker, ni l'identifiant, ni le mot de passe
// n'apparaissent dans le code : tout est saisi dans Paramètres > Home Assistant et stocké dans <CFG>/mqtt.json
// (hors du dépôt, droits 600). Le mot de passe n'est jamais renvoyé par l'API ni écrit dans les journaux.
//
// ROBUSTESSE : tout ce qui touche au réseau MQTT est isolé ici et enveloppé : un broker éteint, injoignable ou qui
// refuse les identifiants ne fait que passer l'état en « erreur » (reconnexion espacée) ; aucune exception ne
// remonte vers le reste du serveur et aucun appel ne bloque la boucle d'événements (relevés avec délai maximal).
const fs = require("fs");
const path = require("path");
const os = require("os");
const { MqttClient, explainError } = require("./mqtt-lite.js");

const DEFAULTS = {
  enabled: false, host: "", port: 1883, username: "", password: "",
  tls: false, tlsInsecure: false,
  baseTopic: "gravityos", discoveryPrefix: "homeassistant", intervalSec: 30,
};
const SLOW_DISK_MS = 5 * 60 * 1000;      // santé / température des disques (SMART)
const SLOW_UPDATES_MS = 30 * 60 * 1000;  // nombre de mises à jour (système et Magasin)

function slug(s, sep = "_") {
  const r = String(s).normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[^a-z0-9]+/g, sep);
  const trimmed = r.split(sep).filter(Boolean).join(sep);
  return trimmed || "x";
}
const round = (n, d = 1) => (typeof n === "number" && isFinite(n) ? Math.round(n * 10 ** d) / 10 ** d : null);

// Relevé avec délai maximal : une source qui se bloque (disque en défaut…) donne `undefined` au lieu de figer la boucle
function safe(fn, ms = 8000) {
  return new Promise((resolve) => {
    const t = setTimeout(() => resolve(undefined), ms);
    t.unref?.();
    try { Promise.resolve(fn()).then((v) => { clearTimeout(t); resolve(v); }, () => { clearTimeout(t); resolve(undefined); }); }
    catch { clearTimeout(t); resolve(undefined); }
  });
}

// ── /proc/mdstat ───────────────────────────────────────────────────────────────
function parseMdstat(text) {
  const lines = String(text || "").split("\n");
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = lines[i].match(/^(md\d+)\s*:\s*(active|inactive)\s*(\S+)?/);
    if (!m) continue;
    let degraded = false, action = null, progress = null;
    for (let j = i + 1; j < Math.min(lines.length, i + 4); j++) {
      if (!lines[j].trim() || /^md\d+\s*:/.test(lines[j])) break;
      const h = lines[j].match(/\[\d+\/\d+\]\s*\[([U_]+)\]/);
      if (h && h[1].includes("_")) degraded = true;
      const a = lines[j].match(/(resync|recovery|reshape|check)\s*=\s*([\d.]+)%/);
      if (a) { action = a[1]; progress = Number(a[2]); }
    }
    const level = (m[3] || "").replace(/^raid/, "");
    let state = "ok";
    if (m[2] === "inactive") state = "inactive";
    else if (degraded) state = action === "recovery" ? "rebuilding" : "degraded";
    else if (action && action !== "check") state = "rebuilding";
    out.push({
      device: m[1], level, state,
      progress: action ? progress : 100,
      problem: state === "inactive" || degraded,
    });
  }
  return out;
}

// ── Entités de la découverte Home Assistant (fonctions pures, testées) ─────────
// ctx : { nodeId, hostName, base, discoveryPrefix, version, url }
function topicsOf(ctx) {
  return { state: `${ctx.base}/${ctx.nodeId}/state`, status: `${ctx.base}/${ctx.nodeId}/status` };
}
function buildEntities(ctx, snap) {
  const tp = topicsOf(ctx);
  const device = {
    identifiers: [`gravityos_${ctx.nodeId}`],
    name: ctx.hostName, manufacturer: "GravityOS", model: "NAS", sw_version: ctx.version,
    ...(ctx.url ? { configuration_url: ctx.url } : {}),
  };
  const ents = [];
  const add = (component, id, name, extra, opts = {}) => {
    ents.push({
      component, id,
      payload: {
        name, unique_id: `gravityos_${ctx.nodeId}_${id}`, state_topic: tp.state,
        ...(opts.noAvailability ? {} : { availability_topic: tp.status, payload_available: "online", payload_not_available: "offline" }),
        device, ...extra,
      },
    });
  };
  const tpl = (expr) => `{{ ${expr} }}`;
  const sensor = (id, name, expr, extra) => add("sensor", id, name, { value_template: tpl(expr), ...extra });

  // Disponibilité : « En ligne » suit le topic de statut (retenu « online » / dernière volonté « offline »)
  add("binary_sensor", "online", "En ligne", {
    state_topic: tp.status, device_class: "connectivity", payload_on: "online", payload_off: "offline",
  }, { noAvailability: true });

  sensor("cpu", "CPU", "value_json.cpu", { unit_of_measurement: "%", state_class: "measurement", icon: "mdi:cpu-64-bit", suggested_display_precision: 1 });
  sensor("ram", "Mémoire (RAM)", "value_json.ram", { unit_of_measurement: "%", state_class: "measurement", icon: "mdi:memory", suggested_display_precision: 1 });
  sensor("cpu_temp", "Température CPU", "value_json.cpu_temp", { device_class: "temperature", unit_of_measurement: "°C", state_class: "measurement", suggested_display_precision: 0 });
  sensor("uptime", "Durée de fonctionnement", "value_json.uptime", { device_class: "duration", unit_of_measurement: "s", state_class: "measurement", icon: "mdi:timer-outline" });
  sensor("net_rx", "Réseau : réception", "value_json.net_rx", { device_class: "data_rate", unit_of_measurement: "MB/s", state_class: "measurement", suggested_display_precision: 2 });
  sensor("net_tx", "Réseau : émission", "value_json.net_tx", { device_class: "data_rate", unit_of_measurement: "MB/s", state_class: "measurement", suggested_display_precision: 2 });
  sensor("docker_running", "Conteneurs Docker en marche", "value_json.docker_running", { state_class: "measurement", icon: "mdi:docker" });
  sensor("vms_running", "Machines virtuelles en marche", "value_json.vms_running", { state_class: "measurement", icon: "mdi:monitor" });
  sensor("updates_system", "Mises à jour du système", "value_json.updates_system", { state_class: "measurement", icon: "mdi:update" });
  sensor("updates_store", "Mises à jour des applications", "value_json.updates_store", { state_class: "measurement", icon: "mdi:store" });

  for (const v of snap.volumes || []) {
    const k = `v_${v.id}`;
    sensor(`${k}_used`, `Volume ${v.label} : utilisé`, `value_json.volumes['${v.id}'].used_pct`, { unit_of_measurement: "%", state_class: "measurement", icon: "mdi:harddisk", suggested_display_precision: 1 });
    sensor(`${k}_free`, `Volume ${v.label} : libre`, `value_json.volumes['${v.id}'].free_gb`, { device_class: "data_size", unit_of_measurement: "GB", state_class: "measurement", icon: "mdi:harddisk", suggested_display_precision: 1 });
  }
  for (const d of snap.disks || []) {
    const k = `d_${d.id}`;
    sensor(`${k}_health`, `Disque ${d.label} : santé`, `value_json.disks['${d.id}'].health`, { device_class: "enum", options: ["ok", "failed", "unknown"], icon: "mdi:heart-pulse" });
    sensor(`${k}_temp`, `Disque ${d.label} : température`, `value_json.disks['${d.id}'].temp`, { device_class: "temperature", unit_of_measurement: "°C", state_class: "measurement", suggested_display_precision: 0 });
  }
  if ((snap.raid || []).length) {
    for (const r of snap.raid) {
      const k = `r_${r.id}`;
      sensor(`${k}_state`, `RAID ${r.label} : état`, `value_json.raid['${r.id}'].state`, { device_class: "enum", options: ["ok", "degraded", "rebuilding", "inactive"], icon: "mdi:database-sync" });
      sensor(`${k}_progress`, `RAID ${r.label} : progression`, `value_json.raid['${r.id}'].progress`, { unit_of_measurement: "%", state_class: "measurement", icon: "mdi:progress-clock", suggested_display_precision: 1 });
    }
    // device_class « problem » : ON = problème (grappe dégradée ou inactive), OFF = en bonne santé
    add("binary_sensor", "raid_problem", "RAID", {
      value_template: tpl("value_json.raid_problem"), device_class: "problem", payload_on: "ON", payload_off: "OFF",
    });
  }
  return ents.map((e) => ({ ...e, topic: `${ctx.discoveryPrefix}/${e.component}/${ctx.nodeId}/${e.id}/config` }));
}
function buildState(snap) {
  const st = {
    cpu: snap.cpu ?? null, ram: snap.ram ?? null, cpu_temp: snap.cpuTemp ?? null, uptime: snap.uptime ?? null,
    net_rx: snap.netRx ?? null, net_tx: snap.netTx ?? null,
    docker_running: snap.docker ?? null, vms_running: snap.vms ?? null,
    updates_system: snap.updatesSystem ?? null, updates_store: snap.updatesStore ?? null,
    volumes: {}, disks: {}, raid: {},
  };
  for (const v of snap.volumes || []) st.volumes[v.id] = { used_pct: v.usedPct ?? null, free_gb: v.freeGb ?? null };
  for (const d of snap.disks || []) st.disks[d.id] = { health: d.health || "unknown", temp: d.temp ?? null };
  for (const r of snap.raid || []) st.raid[r.id] = { state: r.state, progress: r.progress ?? null };
  if ((snap.raid || []).length) st.raid_problem = snap.raid.some((r) => r.problem) ? "ON" : "OFF";
  return st;
}

// ── Configuration ──────────────────────────────────────────────────────────────
const HOST_RE = /^[A-Za-z0-9._:\-\[\]]{1,253}$/;
const TOPIC_RE = /^[A-Za-z0-9_\-]+(\/[A-Za-z0-9_\-]+)*$/;
function validateInput(input, current) {
  const i = input || {};
  const cfg = { ...DEFAULTS, ...current };
  if (i.enabled !== undefined) cfg.enabled = i.enabled === true;
  if (i.host !== undefined) {
    const h = String(i.host).trim();
    if (h && !HOST_RE.test(h)) throw new Error("Adresse du broker invalide (nom d'hôte ou adresse IP)");
    cfg.host = h;
  }
  if (i.port !== undefined) {
    const p = Number(i.port);
    if (!Number.isInteger(p) || p < 1 || p > 65535) throw new Error("Port invalide (1 à 65535)");
    cfg.port = p;
  }
  if (i.username !== undefined) {
    const u = String(i.username);
    if (u.length > 256 || /[\u0000-\u001f]/.test(u)) throw new Error("Identifiant invalide");
    cfg.username = u.trim();
  }
  // Mot de passe : vide / absent = inchangé (il n'est jamais renvoyé à l'interface) ; clearPassword l'efface
  if (i.clearPassword === true) cfg.password = "";
  else if (typeof i.password === "string" && i.password !== "") {
    if (i.password.length > 256 || /[\u0000-\u001f]/.test(i.password)) throw new Error("Mot de passe invalide");
    cfg.password = i.password;
  }
  if (i.tls !== undefined) cfg.tls = i.tls === true;
  if (i.tlsInsecure !== undefined) cfg.tlsInsecure = i.tlsInsecure === true;
  if (i.baseTopic !== undefined) {
    const t = String(i.baseTopic).trim().replace(/^\/+|\/+$/g, "");
    if (!TOPIC_RE.test(t)) throw new Error("Préfixe des topics invalide (lettres, chiffres, - _ et /)");
    cfg.baseTopic = t;
  }
  if (i.discoveryPrefix !== undefined) {
    const t = String(i.discoveryPrefix).trim().replace(/^\/+|\/+$/g, "");
    if (!TOPIC_RE.test(t)) throw new Error("Préfixe de découverte invalide (lettres, chiffres, - _ et /)");
    cfg.discoveryPrefix = t;
  }
  if (i.intervalSec !== undefined) {
    const s = Number(i.intervalSec);
    if (!Number.isInteger(s) || s < 10 || s > 3600) throw new Error("Intervalle invalide (10 à 3600 secondes)");
    cfg.intervalSec = s;
  }
  if (cfg.enabled && !cfg.host) throw new Error("Renseignez l'adresse du broker avant d'activer le service");
  return cfg;
}

function create(deps) {
  const { cfgDir, helpers = {}, version = "" } = deps;
  const file = path.join(cfgDir, "mqtt.json");
  const hostName = os.hostname();
  const nodeId = slug(hostName, "-");

  let cfg = { ...DEFAULTS };
  const status = { state: "disabled", lastError: null, connectedAt: null, lastPublishAt: null, entities: 0 };
  let client = null, reconnectTimer = null, tickTimer = null, backoff = 5000, running = false, busy = false, generation = 0;
  let discoverySent = new Map();
  const slow = { disks: { at: 0, data: [], running: false }, updSys: { at: 0, value: null }, updStore: { at: 0, value: null, running: false }, startedAt: Date.now() };

  function loadConfig() {
    try { cfg = { ...DEFAULTS, ...JSON.parse(fs.readFileSync(file, "utf8")) }; } catch { cfg = { ...DEFAULTS }; }
    return cfg;
  }
  function writeConfig(c) {
    fs.mkdirSync(cfgDir, { recursive: true });
    const tmp = file + ".tmp";
    fs.writeFileSync(tmp, JSON.stringify(c, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, file);
    try { fs.chmodSync(file, 0o600); } catch {}
  }
  function publicConfig() {
    const { password, ...rest } = cfg;
    return { ...rest, hasPassword: !!password, nodeId };
  }
  const ctx = () => ({
    nodeId, hostName, base: cfg.baseTopic, discoveryPrefix: cfg.discoveryPrefix, version,
    url: (() => { try { for (const l of Object.values(os.networkInterfaces())) for (const a of l || []) if (a.family === "IPv4" && !a.internal) return `http://${a.address}`; } catch {} return undefined; })(),
  });

  // ── Relevé ──
  async function refreshDisks() {
    if (slow.disks.running || !helpers.listDisks) return;
    slow.disks.running = true;
    try {
      const list = (await safe(() => helpers.listDisks(), 20000)) || [];
      const out = [];
      for (const d of list) {
        const prev = slow.disks.data.find((x) => x.id === slug(d.name));
        const s = (await safe(() => helpers.diskSmart(d.path), 25000)) || {};
        // disque en veille : on garde la dernière valeur connue plutôt que de le réveiller
        out.push({
          id: slug(d.name), label: d.model ? `${d.name} (${d.model})` : d.name,
          health: s.standby && prev ? prev.health : (s.health || "unknown"),
          temp: s.standby && prev ? prev.temp : (s.temp ?? null),
        });
      }
      slow.disks = { at: Date.now(), data: out, running: false };
    } catch { slow.disks.running = false; }
  }
  async function refreshUpdates() {
    if (helpers.countUpgradable && Date.now() - slow.updSys.at > SLOW_UPDATES_MS) {
      const v = await safe(() => helpers.countUpgradable(), 30000);
      if (typeof v === "number") slow.updSys = { at: Date.now(), value: v };
    }
    // Magasin : requêtes vers les registres, on laisse le démarrage se calmer d'abord
    if (helpers.countStoreUpdates && !slow.updStore.running && Date.now() - slow.startedAt > 90000 && Date.now() - slow.updStore.at > SLOW_UPDATES_MS) {
      slow.updStore.running = true;
      const v = await safe(() => helpers.countStoreUpdates(), 120000);
      slow.updStore = { at: Date.now(), value: typeof v === "number" ? v : slow.updStore.value, running: false };
    }
  }
  async function collect() {
    const h = helpers;
    // Les mises à jour et les disques sont rafraîchis en arrière-plan : on n'attend jamais leur fin ici
    if (Date.now() - slow.disks.at > SLOW_DISK_MS) refreshDisks().catch(() => {});
    refreshUpdates().catch(() => {});
    const [load, mem, temp, net, vols, dockerN, vmsN, mdstat, raidNames] = await Promise.all([
      safe(() => h.si?.currentLoad()), safe(() => h.si?.mem()), safe(() => h.si?.cpuTemperature()), safe(() => h.si?.networkStats()),
      safe(() => h.getVolumesList?.()), safe(() => h.countDocker?.()), safe(() => h.countRunningVms?.()),
      safe(() => fs.promises.readFile("/proc/mdstat", "utf8")), safe(() => h.raidNames?.()),
    ]);
    const snap = {};
    snap.cpu = round(load?.currentLoad);
    snap.ram = mem?.total ? round(((mem.total - mem.available) / mem.total) * 100) : null;
    snap.cpuTemp = temp && temp.main > 0 ? round(temp.main) : null;
    snap.uptime = Math.floor(os.uptime());
    snap.netRx = Array.isArray(net) && net[0] && net[0].rx_sec != null ? round(net[0].rx_sec / 1e6, 3) : null;
    snap.netTx = Array.isArray(net) && net[0] && net[0].tx_sec != null ? round(net[0].tx_sec / 1e6, 3) : null;
    snap.docker = typeof dockerN === "number" ? dockerN : null;
    snap.vms = typeof vmsN === "number" ? vmsN : null;
    snap.updatesSystem = slow.updSys.value;
    snap.updatesStore = slow.updStore.value;
    const seen = new Set();
    snap.volumes = (Array.isArray(vols) ? vols : []).map((v) => {
      let id = slug(v.name || v.label), n = 2;
      while (seen.has(id)) id = `${slug(v.name || v.label)}_${n++}`;
      seen.add(id);
      return { id, label: v.label || v.name, usedPct: v.size ? round((v.used / v.size) * 100) : null, freeGb: v.size ? round((v.size - v.used) / 1e9) : null };
    });
    snap.disks = slow.disks.data;
    snap.raid = parseMdstat(mdstat).map((r) => ({ ...r, id: slug(r.device), label: (raidNames && raidNames[r.device]) || r.device }));
    return snap;
  }

  // ── Publication ──
  function syncDiscovery(c, snap) {
    const ents = buildEntities(ctx(), snap);
    const wanted = new Map(ents.map((e) => [e.topic, JSON.stringify(e.payload)]));
    for (const [topic, payload] of wanted) {
      if (discoverySent.get(topic) !== payload && c.publish(topic, payload, { retain: true, qos: 1 })) discoverySent.set(topic, payload);
    }
    // entité disparue (volume démonté, RAID supprimé…) : on la retire de Home Assistant
    for (const topic of [...discoverySent.keys()]) {
      if (!wanted.has(topic) && c.publish(topic, "", { retain: true, qos: 1 })) discoverySent.delete(topic);
    }
    status.entities = wanted.size;
  }
  async function tick(gen) {
    if (busy || !client || !client.connected || gen !== generation) return;
    busy = true;
    try {
      const c = client;
      const snap = await collect();
      if (gen !== generation || !c.connected) return;
      syncDiscovery(c, snap);
      if (c.publish(topicsOf(ctx()).state, JSON.stringify(buildState(snap)))) status.lastPublishAt = Date.now();
    } catch (e) { status.lastError = explainError(e); }
    finally { busy = false; }
  }

  function scheduleReconnect(ms) {
    clearTimeout(reconnectTimer);
    if (!running || !cfg.enabled) return;
    reconnectTimer = setTimeout(() => connectNow().catch(() => {}), ms);
    reconnectTimer.unref?.();
  }
  function stopClient(graceful) {
    clearInterval(tickTimer); tickTimer = null;
    clearTimeout(reconnectTimer); reconnectTimer = null;
    generation++;
    const c = client; client = null;
    if (!c) return;
    try {
      if (graceful && c.connected) c.publish(topicsOf(ctx()).status, "offline", { retain: true, qos: 1 });
      c.removeAllListeners("close");
      c.end();
    } catch {}
  }
  async function connectNow() {
    if (!running) return;
    stopClient(false);
    if (!cfg.enabled || !cfg.host) { status.state = "disabled"; status.lastError = null; return; }
    status.state = "connecting";
    const gen = generation;
    const t = topicsOf(ctx());
    const c = new MqttClient({
      host: cfg.host, port: cfg.port, username: cfg.username || undefined, password: cfg.password || undefined,
      tls: cfg.tls, tlsInsecure: cfg.tlsInsecure, clientId: `gravityos-${nodeId}`, keepalive: 30,
      will: { topic: t.status, payload: "offline", retain: true, qos: 1 },
    });
    client = c;
    let established = false; // l'échec de la connexion initiale est traité par le catch ci-dessous, pas ici
    c.on("close", (err) => {
      if (gen !== generation || !established) return;
      status.state = "error"; status.lastError = err ? err.message : "connexion coupée par le broker"; status.connectedAt = null;
      clearInterval(tickTimer); tickTimer = null; client = null;
      scheduleReconnect(backoff); backoff = Math.min(backoff * 2, 60000);
    });
    try {
      await c.connect();
      if (gen !== generation) { try { c.end(); } catch {} return; }
      established = true;
      backoff = 5000;
      status.state = "connected"; status.lastError = null; status.connectedAt = Date.now();
      discoverySent = new Map(); // le broker peut avoir perdu les messages retenus : on republie tout
      c.publish(t.status, "online", { retain: true, qos: 1 });
      tickTimer = setInterval(() => tick(gen).catch(() => {}), cfg.intervalSec * 1000);
      tickTimer.unref?.();
      tick(gen).catch(() => {});
    } catch (e) {
      if (gen !== generation) return;
      status.state = "error"; status.lastError = e.message;
      client = null;
      scheduleReconnect(e.fatal ? 60000 : backoff); backoff = Math.min(backoff * 2, 60000);
    }
  }

  // ── API publique ──
  return {
    nodeId,
    start() {
      running = true;
      loadConfig();
      connectNow().catch(() => {});
    },
    stop() { running = false; stopClient(true); },
    getConfig() { return publicConfig(); },
    getStatus() { return { ...status, state: cfg.enabled ? status.state : "disabled", nodeId, intervalSec: cfg.intervalSec }; },
    saveConfig(input) {
      const next = validateInput(input, loadConfig());
      writeConfig(next);
      cfg = next;
      backoff = 5000;
      if (running) {
        stopClient(true); // arrêt propre : « offline » publié avant de couper (sinon le broker garderait « online »)
        connectNow().catch(() => {});
      }
      return publicConfig();
    },
    async testConnection(input) {
      let c2;
      try { c2 = validateInput({ ...input, enabled: false }, loadConfig()); } catch (e) { return { ok: false, message: e.message }; }
      if (!c2.host) return { ok: false, message: "Renseignez l'adresse du broker" };
      const c = new MqttClient({
        host: c2.host, port: c2.port, username: c2.username || undefined, password: c2.password || undefined,
        tls: c2.tls, tlsInsecure: c2.tlsInsecure, clientId: `gravityos-test-${Math.random().toString(36).slice(2, 8)}`, keepalive: 15, connectTimeoutMs: 8000,
      });
      try { await c.connect(); c.end(); return { ok: true, message: "Connexion réussie" }; }
      catch (e) { try { c.end(); } catch {} return { ok: false, message: e.message }; }
    },
    // Republie tout de suite la découverte et les valeurs (bouton « Republier »)
    async refreshNow() {
      if (!client || !client.connected) return false;
      discoverySent = new Map();
      await tick(generation);
      return true;
    },
  };
}

module.exports = { create, validateInput, parseMdstat, buildEntities, buildState, topicsOf, slug, DEFAULTS };
