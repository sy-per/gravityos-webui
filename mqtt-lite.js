"use strict";
// Client MQTT 3.1.1 minimal, sans dépendance (le dépôt est public et l'installation se met à jour par git : pas de
// paquet npm de plus à installer). Gère : CONNECT (identifiant/mot de passe, message de dernière volonté), PUBLISH
// QoS 0/1 avec retain, SUBSCRIBE (réception des commandes On/Off, QoS 0), PINGREQ/PINGRESP, DISCONNECT, TLS.
// Aucune fonction ne lève d'exception vers l'appelant : les erreurs réseau sortent par l'événement "close" / un rejet de connect().
const net = require("net");
const tls = require("tls");
const { EventEmitter } = require("events");

const T = { CONNECT: 1, CONNACK: 2, PUBLISH: 3, PUBACK: 4, SUBSCRIBE: 8, SUBACK: 9, PINGREQ: 12, PINGRESP: 13, DISCONNECT: 14 };

const CONNACK_ERRORS = {
  1: "version du protocole refusée par le broker",
  2: "identifiant client refusé par le broker",
  3: "broker indisponible",
  4: "identifiant ou mot de passe incorrect",
  5: "connexion non autorisée (droits insuffisants)",
};

function encodeLength(n) {
  const out = [];
  do {
    let b = n % 128;
    n = Math.floor(n / 128);
    if (n > 0) b |= 0x80;
    out.push(b);
  } while (n > 0);
  return Buffer.from(out);
}
function str(s) {
  const b = Buffer.from(String(s), "utf8");
  if (b.length > 65535) throw new Error("chaîne MQTT trop longue");
  const l = Buffer.alloc(2);
  l.writeUInt16BE(b.length);
  return Buffer.concat([l, b]);
}
function bin(b) {
  const buf = Buffer.isBuffer(b) ? b : Buffer.from(String(b), "utf8");
  const l = Buffer.alloc(2);
  l.writeUInt16BE(buf.length);
  return Buffer.concat([l, buf]);
}
function packet(type, flags, body) {
  return Buffer.concat([Buffer.from([(type << 4) | flags]), encodeLength(body.length), body]);
}

// Traduit une erreur réseau/TLS en message clair pour l'interface (jamais d'identifiants dedans)
function explainError(e) {
  const code = e && e.code;
  if (code === "ECONNREFUSED") return "connexion refusée (broker arrêté ou mauvais port)";
  if (code === "ENOTFOUND" || code === "EAI_AGAIN") return "adresse du broker introuvable (nom inconnu)";
  if (code === "ETIMEDOUT" || code === "ECONNABORTED") return "délai dépassé (broker injoignable)";
  if (code === "EHOSTUNREACH" || code === "ENETUNREACH") return "broker injoignable depuis le NAS (réseau)";
  if (code === "ECONNRESET") return "connexion coupée par le broker (TLS attendu ou refusé ?)";
  if (code === "DEPTH_ZERO_SELF_SIGNED_CERT" || code === "SELF_SIGNED_CERT_IN_CHAIN" || code === "UNABLE_TO_VERIFY_LEAF_SIGNATURE") return "certificat TLS non reconnu (auto-signé ?)";
  if (code === "ERR_TLS_CERT_ALTNAME_INVALID") return "le certificat TLS ne correspond pas à l'adresse du broker";
  if (code && String(code).startsWith("ERR_SSL")) return "échec de la connexion TLS (le broker n'accepte pas TLS sur ce port ?)";
  return (e && e.message) ? String(e.message).slice(0, 160) : "erreur inconnue";
}

class MqttClient extends EventEmitter {
  /**
   * opts : host, port, username?, password?, tls?, tlsInsecure?, clientId, keepalive? (s, défaut 30),
   *        will? { topic, payload, retain?, qos? }, connectTimeoutMs? (défaut 10000)
   */
  constructor(opts) {
    super();
    this.opts = { keepalive: 30, connectTimeoutMs: 10000, ...opts };
    this.socket = null;
    this.connected = false;
    this._buf = Buffer.alloc(0);
    this._nextId = 1;
    this._pingTimer = null;
    this._pongTimer = null;
    this._closed = false;
  }

  connect() {
    return new Promise((resolve, reject) => {
      let settled = false, timer = null;
      const fail = (err) => {
        if (settled) return;
        settled = true; clearTimeout(timer); this._teardown();
        try { this.socket && this.socket.destroy(); } catch {}
        reject(err);
      };
      const ok = () => { if (settled) return; settled = true; clearTimeout(timer); resolve(); };
      const o = this.opts;
      let socket;
      try {
        const base = { host: o.host, port: o.port };
        socket = o.tls
          ? tls.connect({ ...base, servername: net.isIP(o.host) ? undefined : o.host, rejectUnauthorized: !o.tlsInsecure })
          : net.connect(base);
      } catch (e) { return reject(new Error(explainError(e))); }
      this.socket = socket;
      this._closed = false;
      timer = setTimeout(() => fail(new Error("délai dépassé (broker injoignable)")), o.connectTimeoutMs);
      timer.unref?.();
      socket.setNoDelay(true);
      socket.on("error", (e) => { const err = new Error(explainError(e)); err.code = e && e.code; fail(err); this._onClose(err); });
      socket.on("close", () => { fail(new Error("connexion fermée par le broker")); this._onClose(); });
      socket.on("data", (d) => this._onData(d, ok, fail));
      const sendConnect = () => {
        socket.setKeepAlive(true, 30000);
        let flags = 0x02; // clean session
        const parts = [];
        if (o.will) flags |= 0x04 | ((o.will.qos || 0) << 3) | (o.will.retain ? 0x20 : 0);
        if (o.username) flags |= 0x80;
        if (o.username && o.password) flags |= 0x40;
        const head = Buffer.concat([str("MQTT"), Buffer.from([4, flags]), Buffer.from([o.keepalive >> 8, o.keepalive & 0xff])]);
        parts.push(str(o.clientId));
        if (o.will) parts.push(str(o.will.topic), bin(o.will.payload));
        if (o.username) parts.push(str(o.username));
        if (o.username && o.password) parts.push(bin(o.password));
        this._write(packet(T.CONNECT, 0, Buffer.concat([head, ...parts])));
      };
      if (o.tls) socket.once("secureConnect", sendConnect); else socket.once("connect", sendConnect);
    });
  }

  _write(buf) {
    const s = this.socket;
    if (!s || s.destroyed) return false;
    try { s.write(buf, () => {}); return true; } catch { return false; }
  }

  _onData(d, ok, fail) {
    this._buf = Buffer.concat([this._buf, d]);
    for (;;) {
      if (this._buf.length < 2) return;
      let mult = 1, len = 0, i = 1, b;
      do {
        if (i >= this._buf.length) return; // longueur pas encore complète
        b = this._buf[i++];
        len += (b & 0x7f) * mult;
        mult *= 128;
        if (mult > 128 * 128 * 128 * 128) { this._buf = Buffer.alloc(0); return this._protocolError(fail, "paquet MQTT invalide"); }
      } while (b & 0x80);
      if (this._buf.length < i + len) return;
      const first = this._buf[0], type = first >> 4;
      const body = this._buf.subarray(i, i + len);
      this._buf = this._buf.subarray(i + len);
      if (type === T.CONNACK) {
        const code = body[1];
        if (code === 0) { this.connected = true; this._startPing(); ok(); this.emit("connect"); }
        else { const e = new Error(CONNACK_ERRORS[code] || `connexion refusée par le broker (code ${code})`); e.code = "CONNACK_" + code; e.fatal = code === 4 || code === 5; fail(e); }
      } else if (type === T.PINGRESP) {
        clearTimeout(this._pongTimer); this._pongTimer = null;
      } else if (type === T.PUBLISH) {
        // Message reçu (commandes) : topic, [identifiant de paquet si QoS > 0], charge utile
        try {
          const qos = (first >> 1) & 3, retain = !!(first & 1);
          const tl = body.readUInt16BE(0);
          const topic = body.subarray(2, 2 + tl).toString("utf8");
          let p = 2 + tl;
          if (qos > 0) { this._write(Buffer.from([T.PUBACK << 4, 2, body[p], body[p + 1]])); p += 2; }
          this.emit("message", topic, body.subarray(p), { retain, qos });
        } catch { /* paquet mal formé ou écouteur en erreur : on ignore, la connexion continue */ }
      }
      // PUBACK, SUBACK… : ignorés (QoS 1 sans suivi)
    }
  }

  _protocolError(fail, msg) { const e = new Error(msg); fail(e); this.end(); }

  _startPing() {
    const every = Math.max(5, Math.floor(this.opts.keepalive / 2)) * 1000;
    this._pingTimer = setInterval(() => {
      if (!this._write(Buffer.from([T.PINGREQ << 4, 0]))) return;
      clearTimeout(this._pongTimer);
      this._pongTimer = setTimeout(() => { try { this.socket && this.socket.destroy(); } catch {} }, this.opts.keepalive * 1500);
      this._pongTimer.unref?.();
    }, every);
    this._pingTimer.unref?.();
  }

  _teardown() {
    clearInterval(this._pingTimer); clearTimeout(this._pongTimer);
    this._pingTimer = null; this._pongTimer = null;
    this.connected = false;
  }

  _onClose(err) {
    const was = this.connected;
    this._teardown();
    if (this._closed) return;
    this._closed = true;
    try { this.socket && this.socket.destroy(); } catch {}
    this.emit("close", err || null, was);
  }

  /** Publie un message ; renvoie false si la connexion n'est pas prête (le message est alors perdu, jamais mis en file). */
  publish(topic, payload, { retain = false, qos = 0 } = {}) {
    if (!this.connected) return false;
    try {
      const q = qos ? 1 : 0;
      const parts = [str(topic)];
      if (q) { const id = Buffer.alloc(2); id.writeUInt16BE(this._nextId); this._nextId = (this._nextId % 65535) + 1; parts.push(id); }
      parts.push(Buffer.isBuffer(payload) ? payload : Buffer.from(String(payload), "utf8"));
      return this._write(packet(T.PUBLISH, (q << 1) | (retain ? 1 : 0), Buffer.concat(parts)));
    } catch { return false; }
  }

  /** Abonnement à un filtre de topics (QoS 0). Les messages reçus sortent par l'événement "message". */
  subscribe(filter) {
    if (!this.connected) return false;
    try {
      const id = Buffer.alloc(2); id.writeUInt16BE(this._nextId); this._nextId = (this._nextId % 65535) + 1;
      return this._write(packet(T.SUBSCRIBE, 2, Buffer.concat([id, str(filter), Buffer.from([0])])));
    } catch { return false; }
  }

  /** Fermeture propre (le message de dernière volonté n'est alors PAS envoyé : publier "offline" avant). */
  end() {
    this._closed = true;
    this._teardown();
    const s = this.socket;
    if (!s) return;
    try { s.write(Buffer.from([T.DISCONNECT << 4, 0]), () => { try { s.destroy(); } catch {} }); } catch { try { s.destroy(); } catch {} }
    setTimeout(() => { try { s.destroy(); } catch {} }, 500).unref?.();
  }
}

module.exports = { MqttClient, explainError, CONNACK_ERRORS };
