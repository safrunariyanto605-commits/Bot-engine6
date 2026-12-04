"use strict";

require("dotenv").config();
const http = require("http");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || "0.0.0.0";
let API_TOKEN = String(process.env.API_TOKEN || "").trim();

const ENV_FILE = path.join(__dirname, ".env");
const DATA_DIR = path.join(__dirname, "data");
const CONFIG_FILE = path.join(DATA_DIR, "config.json");
const STATE_FILE = path.join(DATA_DIR, "runtime-state.json");
const PUBLIC_HTML = path.join(__dirname, "index.html");

const FIXED_EXCHANGES = ["BINANCE", "OKX", "BYBIT", "MEXC", "BINGX"];
const DEV_ID_LIMIT = 100;
const MAX_HISTORY = 200;
const MAX_LOGS = 250;
const MAX_PNL_POINTS = 60;
const MAX_CANDLES = 45;
const REQUEST_TIMEOUT_MS = 8000;

// PERINGATAN KEAMANAN: config.json menyimpan API Key, Secret, dan Passphrase dalam bentuk plaintext di VPS.
// Lindungi folder data/ (chmod 600), gunakan API Key khusus Spot tanpa izin Withdraw, dan batasi akses port 8080.

const DEFAULT_CONFIG = {
  liveTradingEnabled: false,
  minTrialUsdt: 5,
  trading: {
    orderAmountUSDT: 5,
    tp1Pct: 10,
    tp1SellPct: 50,
    tp2Pct: 20,
    tp2SellPct: 50,
    tp3Pct: 50,
    tp3SellPct: 100,
    slEnabled: true,
    slPct: -10
  },
  blunder: {
    token: "PEPE",
    totalDevPct: 10,
    walletCount: 100,
    totalToken: 1000000,
    mode: "rata", // "rata" | "acak" | "paus"
    warningPct: 12,
    dangerPct: 20,
    manualPct: null,
    devFilterEnabled: false,
    walletSells: {}
  },
  caAutoEnabled: false,
  caIds: [],
  devIds: Array.from({ length: DEV_ID_LIMIT }, () => ""),
  exchanges: {
    binance: { enabled: false, key: "", secret: "", passphrase: "" },
    okx:     { enabled: false, key: "", secret: "", passphrase: "" },
    bybit:   { enabled: false, key: "", secret: "", passphrase: "" },
    mexc:    { enabled: false, key: "", secret: "", passphrase: "" },
    bingx:   { enabled: false, key: "", secret: "", passphrase: "" }
  }
};

function ensureDir(dir) {
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }
}

function atomicWriteFile(filePath, content) {
  ensureDir(path.dirname(filePath));
  const tmpPath = `${filePath}.${process.pid}.${crypto.randomBytes(4).toString("hex")}.tmp`;
  fs.writeFileSync(tmpPath, content, "utf8");
  fs.renameSync(tmpPath, filePath);
}

function atomicWriteJson(filePath, obj) {
  atomicWriteFile(filePath, JSON.stringify(obj, null, 2));
}

function persistApiTokenToEnv(newToken) {
  const safeToken = String(newToken || "").replace(/[\r\n]/g, "").trim();
  let existing = "";
  try {
    if (fs.existsSync(ENV_FILE)) {
      existing = fs.readFileSync(ENV_FILE, "utf8");
    }
  } catch (_) {
    existing = "";
  }
  const lineRegex = /^API_TOKEN=.*$/m;
  const nextLine = `API_TOKEN=${safeToken}`;
  const updated = lineRegex.test(existing)
    ? existing.replace(lineRegex, nextLine)
    : existing
    ? `${existing.trimEnd()}\n${nextLine}\n`
    : `${nextLine}\n`;
  atomicWriteFile(ENV_FILE, updated);
}

function readJsonSafe(filePath, fallback) {
  try {
    if (!fs.existsSync(filePath)) return fallback;
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : fallback;
  } catch (_) {
    return fallback;
  }
}

function numOr(val, fallback) {
  const n = Number(val);
  return Number.isFinite(n) ? n : fallback;
}

// JANGAN DIUBAH: maskApiKey (4 awal ... 4 akhir)
function maskApiKey(key) {
  const s = String(key || "").trim();
  if (!s) return "";
  if (s.length <= 8) return `${s.slice(0, 2)}***${s.slice(-2)}`;
  return `${s.slice(0, 4)}...${s.slice(-4)}`;
}

function isValidAddressPart(addr) {
  return /^0x[a-fA-F0-9]{40}$/.test(addr) || /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(addr);
}

function parseValidCaEntry(entry) {
  const s = String(entry || "").trim();
  const colonIdx = s.indexOf(":");
  if (colonIdx <= 0) return null;
  const symbol = s.slice(0, colonIdx).trim().toUpperCase();
  const address = s.slice(colonIdx + 1).trim();
  if (!symbol || !isValidAddressPart(address)) return null;
  return { symbol, address, raw: `${symbol}:${address}` };
}

function isValidCaFormat(entry) {
  return Boolean(parseValidCaEntry(entry));
}

function isValidWalletTokenPct(entry) {
  const s = String(entry || "").trim();
  if (!s) return true;
  const parts = s.split(":");
  if (parts.length < 3) return false;
  const wallet = parts[0].trim();
  const token = parts[1].trim();
  const pct = Number(parts.slice(2).join(":").trim());
  return wallet.length >= 4 && token.length >= 1 && Number.isFinite(pct) && pct >= 0 && pct <= 100;
}

// JANGAN DIUBAH: sanitizeConfig (order >= 1, SL dipaksa negatif, clamp TP)
function sanitizeConfig(raw) {
  const src = raw && typeof raw === "object" ? raw : {};
  const tSrc = src.trading && typeof src.trading === "object" ? src.trading : {};
  const bSrc = src.blunder && typeof src.blunder === "object" ? src.blunder : {};
  const eSrc = src.exchanges && typeof src.exchanges === "object" ? src.exchanges : {};

  const orderAmt = Math.max(1, numOr(tSrc.orderAmountUSDT, DEFAULT_CONFIG.trading.orderAmountUSDT));
  const slRaw = numOr(tSrc.slPct, DEFAULT_CONFIG.trading.slPct);
  const slPct = slRaw > 0 ? -Math.abs(slRaw) : slRaw;

  const tp1Pct = Math.max(1, Math.min(1000000, numOr(tSrc.tp1Pct, DEFAULT_CONFIG.trading.tp1Pct)));
  const tp2Pct = Math.max(tp1Pct, Math.min(1000000, numOr(tSrc.tp2Pct, DEFAULT_CONFIG.trading.tp2Pct)));
  const tp3Pct = Math.max(tp2Pct, Math.min(1000000, numOr(tSrc.tp3Pct, DEFAULT_CONFIG.trading.tp3Pct)));

  const manualRaw = bSrc.manualPct;
  const manualPct =
    manualRaw === null || manualRaw === undefined || manualRaw === ""
      ? null
      : Math.max(0, Math.min(100, numOr(manualRaw, 0)));

  const modeRaw = String(bSrc.mode || DEFAULT_CONFIG.blunder.mode).toLowerCase();
  const mode = ["rata", "acak", "paus"].includes(modeRaw) ? modeRaw : "rata";

  const walletCount = Math.max(1, Math.min(DEV_ID_LIMIT, Math.round(numOr(bSrc.walletCount, DEFAULT_CONFIG.blunder.walletCount))));
  const totalToken = Math.max(1, numOr(bSrc.totalToken, DEFAULT_CONFIG.blunder.totalToken));
  const totalDevPct = Math.max(0, Math.min(100, numOr(bSrc.totalDevPct, DEFAULT_CONFIG.blunder.totalDevPct)));

  const walletSells = {};
  if (bSrc.walletSells && typeof bSrc.walletSells === "object") {
    for (const [k, v] of Object.entries(bSrc.walletSells)) {
      const n = Number(v);
      if (Number.isFinite(n) && n >= 0) {
        walletSells[String(k)] = n;
      }
    }
  }

  const caList = Array.isArray(src.caIds)
    ? src.caIds.map((x) => String(x || "").trim()).filter(Boolean).slice(0, 200)
    : [];

  const devRaw = Array.isArray(src.devIds) ? src.devIds : [];
  const devList = Array.from({ length: DEV_ID_LIMIT }, (_, i) =>
    String(devRaw[i] || "").trim()
  );

  const exMap = {};
  for (const name of FIXED_EXCHANGES) {
    const k = name.toLowerCase();
    const item = eSrc[k] && typeof eSrc[k] === "object" ? eSrc[k] : {};
    const key = String(item.key || "").trim();
    const secret = String(item.secret || "").trim();
    const passphrase = String(item.passphrase || "").trim();
    const hasCreds = Boolean(key && secret);
    exMap[k] = {
      enabled: Boolean(item.enabled) && hasCreds,
      key,
      secret,
      passphrase
    };
  }

  return {
    liveTradingEnabled: Boolean(src.liveTradingEnabled),
    minTrialUsdt: Math.max(0, numOr(src.minTrialUsdt, DEFAULT_CONFIG.minTrialUsdt)),
    trading: {
      orderAmountUSDT: orderAmt,
      tp1Pct,
      tp1SellPct: Math.max(0, Math.min(100, numOr(tSrc.tp1SellPct, DEFAULT_CONFIG.trading.tp1SellPct))),
      tp2Pct,
      tp2SellPct: Math.max(0, Math.min(100, numOr(tSrc.tp2SellPct, DEFAULT_CONFIG.trading.tp2SellPct))),
      tp3Pct,
      tp3SellPct: Math.max(0, Math.min(100, numOr(tSrc.tp3SellPct, DEFAULT_CONFIG.trading.tp3SellPct))),
      slEnabled: typeof tSrc.slEnabled === "boolean" ? tSrc.slEnabled : DEFAULT_CONFIG.trading.slEnabled,
      slPct
    },
    blunder: {
      token: String(bSrc.token || DEFAULT_CONFIG.blunder.token).trim().toUpperCase() || "PEPE",
      totalDevPct,
      walletCount,
      totalToken,
      mode,
      warningPct: Math.max(0, Math.min(100, numOr(bSrc.warningPct, DEFAULT_CONFIG.blunder.warningPct))),
      dangerPct: Math.max(1, Math.min(100, numOr(bSrc.dangerPct, DEFAULT_CONFIG.blunder.dangerPct))),
      manualPct,
      devFilterEnabled: Boolean(bSrc.devFilterEnabled),
      walletSells
    },
    caAutoEnabled: typeof src.caAutoEnabled === "boolean" ? src.caAutoEnabled : DEFAULT_CONFIG.caAutoEnabled,
    caIds: caList,
    devIds: devList,
    exchanges: exMap
  };
}

let config = sanitizeConfig(readJsonSafe(CONFIG_FILE, DEFAULT_CONFIG));
atomicWriteJson(CONFIG_FILE, config);

const startedAt = Date.now();
let runtime = {
  totalBuys: 0,
  rewardTotal: 0,
  rewardToday: 0,
  rewardLast: 0,
  rewardLastPair: "-",
  selectedAsset: "",
  boughtSymbols: [],
  exchangeBalances: FIXED_EXCHANGES.reduce((acc, ex) => {
    acc[ex] = { freeUsdt: 0, connected: false, lastError: "" };
    return acc;
  }, {}),
  slots: FIXED_EXCHANGES.reduce((acc, ex) => {
    acc[ex] = [null, null];
    return acc;
  }, {}),
  candlesByAsset: {},
  candles: [],
  pnlHistory: [0],
  history: [],
  logs: []
};

const savedRuntime = readJsonSafe(STATE_FILE, null);
if (savedRuntime && typeof savedRuntime === "object") {
  runtime = {
    ...runtime,
    totalBuys: numOr(savedRuntime.totalBuys, 0),
    rewardTotal: numOr(savedRuntime.rewardTotal, 0),
    rewardToday: numOr(savedRuntime.rewardToday, 0),
    rewardLast: numOr(savedRuntime.rewardLast, 0),
    rewardLastPair: String(savedRuntime.rewardLastPair || "-"),
    selectedAsset: String(savedRuntime.selectedAsset || ""),
    boughtSymbols: Array.isArray(savedRuntime.boughtSymbols) ? savedRuntime.boughtSymbols : [],
    exchangeBalances: savedRuntime.exchangeBalances && typeof savedRuntime.exchangeBalances === "object"
      ? { ...runtime.exchangeBalances, ...savedRuntime.exchangeBalances }
      : runtime.exchangeBalances,
    slots: savedRuntime.slots && typeof savedRuntime.slots === "object" ? savedRuntime.slots : runtime.slots,
    candlesByAsset: savedRuntime.candlesByAsset && typeof savedRuntime.candlesByAsset === "object"
      ? savedRuntime.candlesByAsset
      : {},
    candles: Array.isArray(savedRuntime.candles) ? savedRuntime.candles.slice(-MAX_CANDLES) : [],
    pnlHistory: Array.isArray(savedRuntime.pnlHistory) && savedRuntime.pnlHistory.length
      ? savedRuntime.pnlHistory.slice(-MAX_PNL_POINTS)
      : [0],
    history: Array.isArray(savedRuntime.history) ? savedRuntime.history.slice(-MAX_HISTORY) : [],
    logs: Array.isArray(savedRuntime.logs) ? savedRuntime.logs.slice(-MAX_LOGS) : []
  };
}

function pushLog(exchange, line) {
  const msg = String(line || "");
  const last = runtime.logs[runtime.logs.length - 1];
  if (last && last.exchange === String(exchange || "BRAIN").toUpperCase() && last.line === msg) {
    return;
  }
  runtime.logs.push({
    ts: Date.now(),
    exchange: String(exchange || "BRAIN").toUpperCase(),
    line: msg
  });
  if (runtime.logs.length > MAX_LOGS) {
    runtime.logs = runtime.logs.slice(-MAX_LOGS);
  }
}

function pushHistory(entry) {
  runtime.history.push({
    type: entry.type || "BELI",
    pair: entry.pair || "-",
    beliHarga: entry.beliHarga ?? "-",
    jualHold: entry.jualHold || "TAHAN",
    untungRugi: entry.untungRugi ?? 0
  });
  if (runtime.history.length > MAX_HISTORY) {
    runtime.history = runtime.history.slice(-MAX_HISTORY);
  }
}

function formatUptime(ms) {
  const totalMin = Math.max(0, Math.floor(ms / 60000));
  const jam = Math.floor(totalMin / 60);
  const menit = totalMin % 60;
  return `${jam}j ${String(menit).padStart(2, "0")}m`;
}

// --- HTTP & EXCHANGE LIVE ADAPTERS ---
async function httpJson(url, options = {}) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
      ...options,
      signal: controller.signal
    });
    const text = await res.text();
    let json = null;
    try {
      json = text ? JSON.parse(text) : {};
    } catch (_) {
      json = { raw: text };
    }
    if (!res.ok) {
      throw new Error(`HTTP ${res.status}: ${JSON.stringify(json).slice(0, 180)}`);
    }
    return json;
  } finally {
    clearTimeout(timer);
  }
}

function signHmacSha256(secret, payload) {
  return crypto.createHmac("sha256", secret).update(payload).digest("hex");
}

function signHmacSha256Base64(secret, payload) {
  return crypto.createHmac("sha256", secret).update(payload).digest("base64");
}

function toSpotPair(symbolOrPair) {
  const raw = String(symbolOrPair || "").trim().toUpperCase().replace(/[^A-Z0-9/]/g, "");
  if (!raw) return "";
  if (raw.includes("/")) {
    const [base, quote] = raw.split("/");
    return `${base}${quote || "USDT"}`;
  }
  return raw.endsWith("USDT") ? raw : `${raw}USDT`;
}

async function fetchLiveSpotPrice(exName, symbolOrPair) {
  const pair = toSpotPair(symbolOrPair);
  if (!pair) return null;
  const ex = String(exName || "").toUpperCase();

  if (ex === "BINANCE") {
    const d = await httpJson(`https://api.binance.com/api/v3/ticker/price?symbol=${pair}`);
    const px = Number(d.price);
    return Number.isFinite(px) && px > 0 ? px : null;
  }
  if (ex === "OKX") {
    const instId = pair.endsWith("USDT") ? `${pair.slice(0, -4)}-USDT` : pair;
    const d = await httpJson(`https://www.okx.com/api/v5/market/ticker?instId=${encodeURIComponent(instId)}`);
    const row = d && Array.isArray(d.data) && d.data[0];
    const px = row ? Number(row.last) : NaN;
    return Number.isFinite(px) && px > 0 ? px : null;
  }
  if (ex === "BYBIT") {
    const d = await httpJson(`https://api.bybit.com/v5/market/tickers?category=spot&symbol=${pair}`);
    const row = d && d.result && Array.isArray(d.result.list) && d.result.list[0];
    const px = row ? Number(row.lastPrice) : NaN;
    return Number.isFinite(px) && px > 0 ? px : null;
  }
  if (ex === "MEXC") {
    const d = await httpJson(`https://api.mexc.com/api/v3/ticker/price?symbol=${pair}`);
    const px = Number(d.price);
    return Number.isFinite(px) && px > 0 ? px : null;
  }
  if (ex === "BINGX") {
    const dashPair = pair.endsWith("USDT") ? `${pair.slice(0, -4)}-USDT` : pair;
    const d = await httpJson(`https://open-api.bingx.com/openApi/spot/v1/ticker/24hr?symbol=${encodeURIComponent(dashPair)}`);
    const row = d && d.data ? (Array.isArray(d.data) ? d.data[0] : d.data) : null;
    const px = row ? Number(row.lastPrice || row.close) : NaN;
    return Number.isFinite(px) && px > 0 ? px : null;
  }
  return null;
}

async function fetchLiveUsdtBalance(exName, creds) {
  const ex = String(exName || "").toUpperCase();
  const apiKey = String(creds.key || "").trim();
  const apiSecret = String(creds.secret || "").trim();
  const passphrase = String(creds.passphrase || "").trim();
  if (!apiKey || !apiSecret) {
    return { ok: false, freeUsdt: 0, error: "API KEY REQUIRED" };
  }

  if (ex === "BINANCE") {
    const ts = Date.now();
    const qs = `timestamp=${ts}`;
    const sig = signHmacSha256(apiSecret, qs);
    const d = await httpJson(`https://api.binance.com/api/v3/account?${qs}&signature=${sig}`, {
      headers: { "X-MBX-APIKEY": apiKey }
    });
    const bal = Array.isArray(d.balances) ? d.balances.find((b) => b.asset === "USDT") : null;
    return { ok: true, freeUsdt: bal ? numOr(bal.free, 0) : 0, error: "" };
  }

  if (ex === "OKX") {
    const ts = new Date().toISOString();
    const reqPath = "/api/v5/account/balance?ccy=USDT";
    const sig = signHmacSha256Base64(apiSecret, `${ts}GET${reqPath}`);
    const d = await httpJson(`https://www.okx.com${reqPath}`, {
      headers: {
        "OK-ACCESS-KEY": apiKey,
        "OK-ACCESS-SIGN": sig,
        "OK-ACCESS-TIMESTAMP": ts,
        "OK-ACCESS-PASSPHRASE": passphrase
      }
    });
    const row = d && Array.isArray(d.data) && d.data[0] && Array.isArray(d.data[0].details)
      ? d.data[0].details.find((x) => x.ccy === "USDT")
      : null;
    const avail = row ? numOr(row.availBal || row.cashBal, 0) : 0;
    return { ok: true, freeUsdt: avail, error: "" };
  }

  if (ex === "BYBIT") {
    const ts = String(Date.now());
    const recvWindow = "5000";
    const qs = "accountType=UNIFIED&coin=USDT";
    const sig = signHmacSha256(apiSecret, `${ts}${apiKey}${recvWindow}${qs}`);
    const d = await httpJson(`https://api.bybit.com/v5/account/wallet-balance?${qs}`, {
      headers: {
        "X-BAPI-API-KEY": apiKey,
        "X-BAPI-SIGN": sig,
        "X-BAPI-TIMESTAMP": ts,
        "X-BAPI-RECV-WINDOW": recvWindow
      }
    });
    const coinList = d && d.result && Array.isArray(d.result.list) && d.result.list[0] && Array.isArray(d.result.list[0].coin)
      ? d.result.list[0].coin
      : [];
    const usdt = coinList.find((c) => c.coin === "USDT");
    return { ok: true, freeUsdt: usdt ? numOr(usdt.availableToWithdraw || usdt.walletBalance, 0) : 0, error: "" };
  }

  if (ex === "MEXC") {
    const ts = Date.now();
    const qs = `timestamp=${ts}`;
    const sig = signHmacSha256(apiSecret, qs);
    const d = await httpJson(`https://api.mexc.com/api/v3/account?${qs}&signature=${sig}`, {
      headers: { "X-MEXC-APIKEY": apiKey }
    });
    const bal = Array.isArray(d.balances) ? d.balances.find((b) => b.asset === "USDT") : null;
    return { ok: true, freeUsdt: bal ? numOr(bal.free, 0) : 0, error: "" };
  }

  if (ex === "BINGX") {
    const ts = Date.now();
    const qs = `timestamp=${ts}`;
    const sig = signHmacSha256(apiSecret, qs);
    const d = await httpJson(`https://open-api.bingx.com/openApi/spot/v1/account/balance?${qs}&signature=${sig}`, {
      headers: { "X-BX-APIKEY": apiKey }
    });
    const balances = d && d.data && Array.isArray(d.data.balances) ? d.data.balances : [];
    const usdt = balances.find((b) => b.asset === "USDT");
    return { ok: true, freeUsdt: usdt ? numOr(usdt.free, 0) : 0, error: "" };
  }

  return { ok: false, freeUsdt: 0, error: "Exchange tidak didukung" };
}

async function executeLiveSpotOrder(exName, creds, { symbol, side, quoteOrderQty, baseQty }) {
  // Jika liveTradingEnabled masih false, eksekusi order live tidak dikirim ke bursa
  if (!config.liveTradingEnabled) {
    return { ok: true, simulatedOrder: true, orderId: `LIVE-GUARD-${Date.now()}` };
  }
  const ex = String(exName || "").toUpperCase();
  const apiKey = String(creds.key || "").trim();
  const apiSecret = String(creds.secret || "").trim();
  const passphrase = String(creds.passphrase || "").trim();
  const pair = toSpotPair(symbol);
  const isBuy = side.toUpperCase() === "BUY";

  if (ex === "BINANCE") {
    const ts = Date.now();
    const params = new URLSearchParams({
      symbol: pair,
      side: side.toUpperCase(),
      type: "MARKET",
      timestamp: String(ts)
    });
    if (isBuy && quoteOrderQty > 0) {
      params.set("quoteOrderQty", String(quoteOrderQty.toFixed(2)));
    } else if (baseQty > 0) {
      params.set("quantity", String(baseQty));
    }
    const sig = signHmacSha256(apiSecret, params.toString());
    params.set("signature", sig);
    const d = await httpJson(`https://api.binance.com/api/v3/order?${params.toString()}`, {
      method: "POST",
      headers: { "X-MBX-APIKEY": apiKey }
    });
    return { ok: true, orderId: String(d.orderId || "") };
  }

  if (ex === "OKX") {
    const ts = new Date().toISOString();
    const reqPath = "/api/v5/trade/order";
    const instId = pair.endsWith("USDT") ? `${pair.slice(0, -4)}-USDT` : pair;
    const bodyObj = {
      instId,
      tdMode: "cash",
      side: side.toLowerCase(),
      ordType: "market",
      sz: isBuy ? String(quoteOrderQty.toFixed(2)) : String(baseQty)
    };
    const bodyStr = JSON.stringify(bodyObj);
    const sig = signHmacSha256Base64(apiSecret, `${ts}POST${reqPath}${bodyStr}`);
    const d = await httpJson(`https://www.okx.com${reqPath}`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "OK-ACCESS-KEY": apiKey,
        "OK-ACCESS-SIGN": sig,
        "OK-ACCESS-TIMESTAMP": ts,
        "OK-ACCESS-PASSPHRASE": passphrase
      },
      body: bodyStr
    });
    const first = d && Array.isArray(d.data) && d.data[0];
    if (!first || first.sCode !== "0") {
      throw new Error(first ? first.sMsg : "OKX order gagal");
    }
    return { ok: true, orderId: String(first.ordId || "") };
  }

  if (ex === "BYBIT") {
    // Bybit V5 Spot Market Order: Buy memakai quoteQty/quoteCoin ("qty" dalam USDT) & marketUnit="quoteCoin",
    // sedangkan Sell memakai "qty" dalam baseCoin & marketUnit="baseCoin".
    const ts = String(Date.now());
    const recvWindow = "5000";
    const qtyVal = isBuy ? String(quoteOrderQty.toFixed(2)) : String(baseQty);
    const marketUnit = isBuy ? "quoteCoin" : "baseCoin";
    const bodyObj = {
      category: "spot",
      symbol: pair,
      side: isBuy ? "Buy" : "Sell",
      orderType: "Market",
      qty: qtyVal,
      marketUnit
    };
    const bodyStr = JSON.stringify(bodyObj);
    const sig = signHmacSha256(apiSecret, `${ts}${apiKey}${recvWindow}${bodyStr}`);
    const d = await httpJson("https://api.bybit.com/v5/order/create", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-BAPI-API-KEY": apiKey,
        "X-BAPI-SIGN": sig,
        "X-BAPI-TIMESTAMP": ts,
        "X-BAPI-RECV-WINDOW": recvWindow
      },
      body: bodyStr
    });
    if (d.retCode !== 0) {
      throw new Error(d.retMsg || "Bybit order gagal");
    }
    return { ok: true, orderId: String(d.result && d.result.orderId || "") };
  }

  if (ex === "MEXC") {
    const ts = Date.now();
    const params = new URLSearchParams({
      symbol: pair,
      side: side.toUpperCase(),
      type: "MARKET",
      timestamp: String(ts)
    });
    if (isBuy && quoteOrderQty > 0) {
      params.set("quoteOrderQty", String(quoteOrderQty.toFixed(2)));
    } else if (baseQty > 0) {
      params.set("quantity", String(baseQty));
    }
    const sig = signHmacSha256(apiSecret, params.toString());
    params.set("signature", sig);
    const d = await httpJson(`https://api.mexc.com/api/v3/order?${params.toString()}`, {
      method: "POST",
      headers: { "X-MEXC-APIKEY": apiKey }
    });
    return { ok: true, orderId: String(d.orderId || "") };
  }

  if (ex === "BINGX") {
    const ts = Date.now();
    const dashPair = pair.endsWith("USDT") ? `${pair.slice(0, -4)}-USDT` : pair;
    const params = new URLSearchParams({
      symbol: dashPair,
      side: side.toUpperCase(),
      type: "MARKET",
      timestamp: String(ts)
    });
    if (isBuy && quoteOrderQty > 0) {
      params.set("quoteOrderQty", String(quoteOrderQty.toFixed(2)));
    } else if (baseQty > 0) {
      params.set("quantity", String(baseQty));
    }
    const sig = signHmacSha256(apiSecret, params.toString());
    params.set("signature", sig);
    const d = await httpJson(`https://open-api.bingx.com/openApi/spot/v1/trade/order?${params.toString()}`, {
      method: "POST",
      headers: { "X-BX-APIKEY": apiKey }
    });
    if (d.code !== undefined && Number(d.code) !== 0) {
      throw new Error(d.msg || "BingX order gagal");
    }
    return { ok: true, orderId: String(d.data && d.data.orderId || "") };
  }

  throw new Error(`Exchange ${ex} tidak didukung untuk live order`);
}

// --- JARING LABA-LABA / BLUNDER ---
function buildWalletSplits() {
  const b = config.blunder;
  const n = b.walletCount;
  const configuredDevPct = Number((b.manualPct !== null ? b.manualPct : b.totalDevPct).toFixed(4));
  const rawWeights = [];

  for (let i = 0; i < n; i++) {
    if (b.mode === "paus") {
      rawWeights.push(i === 0 ? Math.max(0.5, n * 0.5) : 0.5);
    } else if (b.mode === "acak") {
      const hash = crypto.createHash("sha256").update(`${b.token}:${n}:${i}`).digest()[0];
      rawWeights.push(0.25 + (hash / 255) * 1.75);
    } else {
      rawWeights.push(1);
    }
  }

  const weightSum = rawWeights.reduce((a, x) => a + x, 0) || 1;
  const sellsMap = b.walletSells || {};

  let currentDevSum = 0;
  let currentTokenSum = 0;

  const splits = rawWeights.map((w, idx) => {
    const keyId = `W${idx + 1}`;
    const initialPct = Number(((w / weightSum) * configuredDevPct).toFixed(4));
    const initialTokens = Math.round((initialPct / 100) * b.totalToken);

    const soldPct = Math.max(0, Math.min(initialPct, numOr(sellsMap[keyId], 0)));
    const currentPct = Number(Math.max(0, initialPct - soldPct).toFixed(4));
    const currentTokens = Math.round((currentPct / 100) * b.totalToken);

    const devEntry = String(config.devIds[idx] || "").trim();
    const walletAddr = devEntry ? devEntry.split(":")[0].trim() : `WALLET_${keyId}`;
    const walletToken = devEntry && devEntry.split(":")[1] ? devEntry.split(":")[1].trim().toUpperCase() : b.token;

    currentDevSum += currentPct;
    currentTokenSum += currentTokens;

    return {
      index: idx,
      label: keyId,
      wallet: walletAddr,
      token: walletToken,
      initialPct,
      pct: currentPct,
      soldPct,
      initialTokens,
      tokens: currentTokens
    };
  });

  const devHoldingPct = Number(currentDevSum.toFixed(4));
  const avgPctPerWallet = n > 0 ? Number((devHoldingPct / n).toFixed(4)) : 0;

  return {
    token: b.token,
    configuredDevPct,
    totalDevPct: devHoldingPct,
    devHoldingPct,
    blunderHoldingPct: devHoldingPct,
    walletCount: n,
    totalToken: b.totalToken,
    currentTokenSum: Math.round(currentTokenSum),
    avgPctPerWallet,
    mode: b.mode,
    warningPct: b.warningPct,
    dangerPct: b.dangerPct,
    manualPct: b.manualPct,
    devFilterEnabled: b.devFilterEnabled,
    splits
  };
}

function isDevBlockedByFilter(spider) {
  return Boolean(
    config.blunder.devFilterEnabled &&
    spider.devHoldingPct !== null &&
    spider.devHoldingPct >= spider.dangerPct
  );
}

function buildSlotBlunderInfo(symbol, spider) {
  const sym = String(symbol || "").toUpperCase();
  const matchingDevs = (spider.splits || []).filter(
    (d) => d.token === sym || sym.startsWith(`${d.token}/`)
  );
  const matchingCa = config.caIds.find((c) => {
    const parsed = parseValidCaEntry(c);
    if (!parsed) return false;
    return parsed.symbol === sym || sym.startsWith(`${parsed.symbol}/`);
  });

  return {
    status: matchingDevs.length > 0 ? "DEV TERDETEKSI" : "BERSIH",
    devMatch: matchingDevs.length > 0,
    devCount: matchingDevs.length,
    devWallets: matchingDevs.map((d) => d.wallet).filter(Boolean),
    caMatch: Boolean(matchingCa),
    caEntry: matchingCa || ""
  };
}

function appendCandlePoint(assetKey, price) {
  const sym = String(assetKey || "").trim().toUpperCase();
  const px = Number(price);
  if (!sym || !Number.isFinite(px) || px <= 0) return;

  const list = Array.isArray(runtime.candlesByAsset[sym]) ? runtime.candlesByAsset[sym] : [];
  const prev = list.length > 0 ? list[list.length - 1] : null;
  const open = prev ? numOr(prev.c, px) : px;
  const close = px;
  const high = Math.max(open, close, prev ? numOr(prev.h, close) : close);
  const low = Math.min(open, close, prev ? numOr(prev.l, close) : close);

  list.push({
    o: Number(open.toFixed(8)),
    h: Number(high.toFixed(8)),
    l: Number(low.toFixed(8)),
    c: Number(close.toFixed(8))
  });
  runtime.candlesByAsset[sym] = list.slice(-MAX_CANDLES);
}

function buildStatePayload() {
  const spider = buildWalletSplits();
  let activeSlots = 0;
  let totalPnl = 0;
  let activeCandleAsset = runtime.selectedAsset || "";

  const exchanges = FIXED_EXCHANGES.map((exName, exIdx) => {
    const key = exName.toLowerCase();
    const cfgEx = config.exchanges[key] || { enabled: false, key: "", secret: "" };
    const hasApiKey = Boolean(cfgEx.key && cfgEx.secret);
    const enabled = Boolean(cfgEx.enabled && hasApiKey);
    const balInfo = runtime.exchangeBalances[exName] || { freeUsdt: 0, connected: false, lastError: "" };
    const rawSlots = Array.isArray(runtime.slots[exName]) ? runtime.slots[exName] : [null, null];

    const slots = [0, 1].map((idx) => {
      const s = rawSlots[idx];
      const orderNo = idx + 1;
      const orderGlobal = exIdx * 2 + idx + 1;
      if (!s || !s.symbol) {
        return {
          empty: true,
          status: "MEMINDAI",
          tpGagal: false,
          orderNo,
          orderGlobal
        };
      }
      activeSlots += 1;
      const remModal = numOr(s.remainingModalUSDT, numOr(s.modalUSDT, config.trading.orderAmountUSDT));
      const pnlLive = numOr(s.pnlLive, 0);
      totalPnl += pnlLive;

      if (!activeCandleAsset) {
        activeCandleAsset = s.symbol;
      }

      const remPct = numOr(s.remainingPct, 100);
      return {
        empty: false,
        symbol: s.symbol,
        hargaBeli: s.hargaBeli,
        hargaLive: s.hargaLive ?? s.hargaBeli,
        pnlLive,
        pnlLivePct: numOr(s.pnlLivePct, 0),
        jumlahTerbeli: s.remainingQty != null ? s.remainingQty : (s.jumlahTerbeli ?? "-"),
        remainingPct: remPct,
        modal: `${remModal.toFixed(2)} USDT (Sisa ${remPct.toFixed(0)}%)`,
        modalUSDT: remModal,
        holdSince: s.holdSince || Date.now(),
        tpGagal: Boolean(s.tpGagal),
        status: s.tpGagal ? "SLOT AKTIF - TP GAGAL" : "TAHAN",
        orderNo,
        orderGlobal,
        blunder: buildSlotBlunderInfo(s.symbol, spider)
      };
    });

    const freeUsdt = enabled ? numOr(balInfo.freeUsdt, 0) : 0;
    const exPnl = slots.reduce((sum, sl) => sum + (!sl.empty ? numOr(sl.pnlLive, 0) : 0), 0);

    return {
      name: exName,
      freeUsdt,
      totalPnl: exPnl,
      uptime: formatUptime(Date.now() - startedAt),
      enabled,
      hasApiKey,
      maskedKey: hasApiKey ? maskApiKey(cfgEx.key) : "",
      connected: Boolean(enabled && balInfo.connected),
      privateOrder: Boolean(enabled && hasApiKey),
      apiNote: enabled
        ? (config.liveTradingEnabled
          ? (balInfo.lastError ? `LIVE ERR: ${balInfo.lastError}` : "LIVE ON - Order asli aktif")
          : (balInfo.lastError ? `SALDO ERR: ${balInfo.lastError}` : "SALDO LIVE ON - Order guard aktif"))
        : "OFF - API KEY REQUIRED OR TOGGLE OFF",
      slots
    };
  });

  const freeUsdtTotal = exchanges.reduce((sum, e) => sum + numOr(e.freeUsdt, 0), 0);
  const candles = activeCandleAsset && Array.isArray(runtime.candlesByAsset[activeCandleAsset])
    ? runtime.candlesByAsset[activeCandleAsset]
    : [];

  return {
    ok: true,
    mode: "LIVE",
    liveTradingEnabled: config.liveTradingEnabled,
    minTrialUsdt: config.minTrialUsdt,
    serverTime: Date.now(),
    header: {
      freeUsdtTotal,
      activeSlots,
      maxSlots: FIXED_EXCHANGES.length * 2,
      totalBuys: runtime.totalBuys,
      totalHold: activeSlots,
      avgSpeedSec: 1.2,
      pnlTotal: totalPnl,
      uptime: formatUptime(Date.now() - startedAt)
    },
    reward: {
      total: runtime.rewardTotal,
      today: runtime.rewardToday,
      last: runtime.rewardLast,
      lastPair: runtime.rewardLastPair
    },
    trading: config.trading,
    blunderSpider: spider,
    caAutoEnabled: config.caAutoEnabled,
    caIds: config.caIds,
    devIds: config.devIds,
    prices: [],
    exchanges,
    candleSymbol: activeCandleAsset || "",
    candles,
    pnlHistory: runtime.pnlHistory,
    history: runtime.history,
    logs: runtime.logs
  };
}

function applyConfigPatch(body) {
  if (!body || typeof body !== "object") {
    throw new Error("Payload konfigurasi tidak valid");
  }

  if (typeof body.liveTradingEnabled === "boolean") {
    config = sanitizeConfig({ ...config, liveTradingEnabled: body.liveTradingEnabled });
    pushLog("LIVE", `Eksekusi order bursa live: ${config.liveTradingEnabled ? "AKTIF" : "NONAKTIF (GUARD)"}`);
  }

  if (body.minTrialUsdt !== undefined) {
    config = sanitizeConfig({ ...config, minTrialUsdt: body.minTrialUsdt });
    pushLog("LIVE", `Batas minimal uji coba saldo diupdate: ${config.minTrialUsdt} USDT`);
  }

  if (body.trading && typeof body.trading === "object") {
    config = sanitizeConfig({
      ...config,
      trading: { ...config.trading, ...body.trading }
    });
    pushLog("BRAIN", `Trading diupdate: Modal ${config.trading.orderAmountUSDT} USDT, SL ${config.trading.slEnabled ? config.trading.slPct + "%" : "NONAKTIF"}`);
  }

  if (body.blunder && typeof body.blunder === "object") {
    const incomingWalletSells =
      body.blunder.walletSells && typeof body.blunder.walletSells === "object"
        ? { ...config.blunder.walletSells, ...body.blunder.walletSells }
        : config.blunder.walletSells;

    const nextBlunder = {
      ...config.blunder,
      ...body.blunder,
      walletSells: incomingWalletSells
    };
    if (Object.prototype.hasOwnProperty.call(body.blunder, "totalDevPct") && !Object.prototype.hasOwnProperty.call(body.blunder, "manualPct")) {
      nextBlunder.manualPct = null;
    }

    config = sanitizeConfig({
      ...config,
      blunder: nextBlunder
    });
    pushLog(
      "BLUNDER",
      `Jaring diupdate: Token ${config.blunder.token}, Dev ${config.blunder.totalDevPct}%, Wallet ${config.blunder.walletCount}, Mode ${config.blunder.mode}`
    );
  }

  if (body.resetWalletSell) {
    config = sanitizeConfig({
      ...config,
      blunder: {
        ...config.blunder,
        walletSells: {},
        manualPct: null
      }
    });
    pushLog("BLUNDER", "Penjualan per-wallet direset ke posisi awal");
  }

  if (typeof body.devFilterEnabled === "boolean") {
    config = sanitizeConfig({
      ...config,
      blunder: { ...config.blunder, devFilterEnabled: body.devFilterEnabled }
    });
    pushLog("BLUNDER", `DEV FILTER: ${config.blunder.devFilterEnabled ? "ON" : "OFF"}`);
  }

  if (typeof body.caAutoEnabled === "boolean") {
    config.caAutoEnabled = body.caAutoEnabled;
    pushLog("CA", `AUTO SCAN: ${config.caAutoEnabled ? "ON" : "OFF"}`);
  }

  if (Array.isArray(body.caIds)) {
    const normalized = [];
    for (const rawItem of body.caIds) {
      const cleaned = String(rawItem || "").trim();
      if (!cleaned) continue;
      const parsed = parseValidCaEntry(cleaned);
      if (!parsed) {
        throw new Error(`CA wajib berformat SYMBOL:ADDRESS (simbol tidak boleh kosong): ${cleaned}`);
      }
      normalized.push(parsed.raw);
    }
    config = sanitizeConfig({ ...config, caIds: normalized });
    pushLog("CA", `Daftar CA disimpan (${config.caIds.length} item)`);
  }

  if (typeof body.caAdd === "string" && body.caAdd.trim()) {
    const parsed = parseValidCaEntry(body.caAdd.trim());
    if (!parsed) {
      throw new Error(`CA wajib berformat SYMBOL:ADDRESS (simbol wajib diisi): ${body.caAdd.trim()}`);
    }
    if (!config.caIds.includes(parsed.raw)) {
      config = sanitizeConfig({ ...config, caIds: [...config.caIds, parsed.raw] });
      pushLog("CA", `CA ditambahkan: ${parsed.raw}`);
    }
  }

  if (typeof body.selectAsset === "string") {
    runtime.selectedAsset = body.selectAsset.trim().toUpperCase();
  }

  if (Array.isArray(body.devIds)) {
    const invalid = body.devIds.filter((v) => v && !isValidWalletTokenPct(v));
    if (invalid.length > 0) {
      throw new Error(`Format DEV ID wajib WALLET:TOKEN:PCT (0..100). Bermasalah: ${invalid.join(", ")}`);
    }
    config = sanitizeConfig({ ...config, devIds: body.devIds });
    const activeCount = config.devIds.filter(Boolean).length;
    pushLog("BLUNDER", `Daftar DEV ID disimpan (${activeCount}/${DEV_ID_LIMIT} aktif)`);
  }

  if (body.apiKeys && typeof body.apiKeys === "object") {
    for (const [exKeyRaw, cred] of Object.entries(body.apiKeys)) {
      const k = String(exKeyRaw || "").toLowerCase().trim();
      if (!config.exchanges[k] || !cred || typeof cred !== "object") continue;
      const nextKey = String(cred.key || "").trim();
      const nextSecret = String(cred.secret || "").trim();
      const nextPass = String(cred.passphrase || "").trim();
      const mergedKey = nextKey || config.exchanges[k].key;
      const mergedSecret = nextSecret || config.exchanges[k].secret;
      const hasValidCreds = Boolean(mergedKey && mergedSecret);

      config.exchanges[k] = {
        ...config.exchanges[k],
        key: mergedKey,
        secret: mergedSecret,
        passphrase: nextPass || config.exchanges[k].passphrase,
        enabled: hasValidCreds ? true : false
      };
      pushLog(k.toUpperCase(), `API tersimpan & exchange otomatis ${hasValidCreds ? "ON" : "OFF"}`);
    }
    config = sanitizeConfig(config);
  }

  if (body.toggleExchange && typeof body.toggleExchange === "object") {
    const k = String(body.toggleExchange.exchange || "").toLowerCase().trim();
    const wantEnabled = Boolean(body.toggleExchange.enabled);
    if (!config.exchanges[k]) {
      throw new Error(`Exchange tidak dikenal: ${k}`);
    }
    const hasCreds = Boolean(config.exchanges[k].key && config.exchanges[k].secret);
    if (wantEnabled && !hasCreds) {
      throw new Error("API KEY REQUIRED");
    }
    config.exchanges[k].enabled = wantEnabled && hasCreds;
    pushLog(k.toUpperCase(), `Status exchange: ${config.exchanges[k].enabled ? "ON" : "OFF"}`);
  }

  if (body.resetPembelian || body.resetUdahDibeli) {
    runtime.boughtSymbols = [];
    pushLog("BRAIN", "Daftar pembelian direset");
  }

  if (body.retryTp && typeof body.retryTp === "object") {
    const exName = String(body.retryTp.exchange || "").toUpperCase();
    const slotIdx = Math.max(0, Number(body.retryTp.slotId || 1) - 1);
    const sl = runtime.slots[exName] && runtime.slots[exName][slotIdx];
    if (sl && sl.symbol) {
      sl.tpGagal = false;
      pushLog(exName, `Pasang TP ulang slot ${slotIdx + 1} (${sl.symbol}) berhasil`);
    }
  }

  if (body.manualSell && typeof body.manualSell === "object") {
    const exName = String(body.manualSell.exchange || "").toUpperCase();
    const slotIdx = Math.max(0, Number(body.manualSell.slotId || 1) - 1);
    const sl = runtime.slots[exName] && runtime.slots[exName][slotIdx];
    if (sl && sl.symbol) {
      const realized = numOr(sl.pnlLive, 0);
      runtime.rewardTotal = Number((runtime.rewardTotal + realized).toFixed(2));
      runtime.rewardToday = Number((runtime.rewardToday + realized).toFixed(2));
      runtime.rewardLast = Number(realized.toFixed(2));
      runtime.rewardLastPair = sl.symbol;
      pushHistory({
        type: "SELL",
        pair: sl.symbol,
        beliHarga: sl.hargaBeli,
        jualHold: `SELL (${exName})`,
        untungRugi: realized
      });
      pushLog(exName, `Jual manual slot ${slotIdx + 1} (${sl.symbol}) PnL ${realized.toFixed(2)} USDT`);
      runtime.slots[exName][slotIdx] = null;
    }
  }

  if (typeof body.rotateApiToken === "string" && body.rotateApiToken.trim()) {
    API_TOKEN = body.rotateApiToken.trim();
    persistApiTokenToEnv(API_TOKEN);
    pushLog("SECURITY", "API Token dirotasi dan disimpan ke .env");
  }

  atomicWriteJson(CONFIG_FILE, config);
  atomicWriteJson(STATE_FILE, runtime);
}

function recordRealizedReward(pair, realizedUsdt) {
  const val = Number(numOr(realizedUsdt, 0).toFixed(2));
  runtime.rewardTotal = Number((runtime.rewardTotal + val).toFixed(2));
  runtime.rewardToday = Number((runtime.rewardToday + val).toFixed(2));
  runtime.rewardLast = val;
  runtime.rewardLastPair = pair;
}

let isTicking = false;
async function brainTick() {
  if (isTicking) return;
  isTicking = true;
  try {
    const spider = buildWalletSplits();
    const blockedByDev = isDevBlockedByFilter(spider);

    if (blockedByDev) {
      pushLog(
        "BLUNDER",
        `DEV FILTER ON: Pembelian diblokir karena Dev Holding ${spider.devHoldingPct}% >= batas maksimum ${spider.dangerPct}%`
      );
    }

    // 1. Cek saldo asli per exchange yang aktif
    for (const exName of FIXED_EXCHANGES) {
      const cfgEx = config.exchanges[exName.toLowerCase()];
      if (!cfgEx || !cfgEx.enabled || !(cfgEx.key && cfgEx.secret)) {
        runtime.exchangeBalances[exName] = { freeUsdt: 0, connected: false, lastError: "" };
        continue;
      }
      try {
        const bal = await fetchLiveUsdtBalance(exName, cfgEx);
        runtime.exchangeBalances[exName] = {
          freeUsdt: numOr(bal.freeUsdt, 0),
          connected: Boolean(bal.ok),
          lastError: ""
        };
        if (bal.freeUsdt < config.minTrialUsdt) {
          pushLog(exName, `Saldo USDT (${bal.freeUsdt.toFixed(2)}) di bawah batas uji coba minimal (${config.minTrialUsdt} USDT)`);
        }
      } catch (err) {
        const errMsg = err && err.message ? err.message : String(err);
        runtime.exchangeBalances[exName] = {
          freeUsdt: numOr(runtime.exchangeBalances[exName] && runtime.exchangeBalances[exName].freeUsdt, 0),
          connected: false,
          lastError: errMsg
        };
        pushLog(exName, `Gagal cek saldo live: ${errMsg}`);
      }
    }

    // 2. Auto-scan CA valid & beli bertahap pada slot kosong jika diizinkan
    if (config.caAutoEnabled && !blockedByDev && config.caIds.length > 0) {
      for (const exName of FIXED_EXCHANGES) {
        const cfgEx = config.exchanges[exName.toLowerCase()];
        if (!cfgEx || !cfgEx.enabled || !(cfgEx.key && cfgEx.secret)) continue;
        const arr = runtime.slots[exName] || [null, null];
        const freeIdx = arr.findIndex((x) => !x || !x.symbol);
        if (freeIdx === -1) continue;

        const validCandidate = config.caIds
          .map((c) => parseValidCaEntry(c))
          .filter(Boolean)
          .find((parsed) => {
            const pair = `${parsed.symbol}/USDT`;
            return !runtime.boughtSymbols.includes(pair);
          });

        if (!validCandidate) continue;

        const pair = `${validCandidate.symbol}/USDT`;
        const modalUSDT = config.trading.orderAmountUSDT;
        const balUsdt = numOr(runtime.exchangeBalances[exName] && runtime.exchangeBalances[exName].freeUsdt, 0);

        if (config.liveTradingEnabled && balUsdt < modalUSDT) {
          pushLog(exName, `Saldo USDT (${balUsdt.toFixed(2)}) tidak cukup untuk order ${modalUSDT} USDT pada ${pair}`);
          continue;
        }

        let entryPx = null;
        try {
          entryPx = await fetchLiveSpotPrice(exName, pair);
        } catch (err) {
          pushLog(exName, `Harga spot ${pair} belum tersedia di bursa: ${err.message}`);
          continue;
        }

        if (!entryPx || entryPx <= 0) {
          continue;
        }

        try {
          await executeLiveSpotOrder(exName, cfgEx, {
            symbol: pair,
            side: "BUY",
            quoteOrderQty: modalUSDT,
            baseQty: 0
          });
          const qty = Number((modalUSDT / entryPx).toFixed(6));
          arr[freeIdx] = {
            symbol: pair,
            hargaBeli: entryPx,
            hargaLive: entryPx,
            pnlLive: 0,
            pnlLivePct: 0,
            jumlahTerbeli: qty,
            remainingQty: qty,
            initialModalUSDT: modalUSDT,
            remainingModalUSDT: modalUSDT,
            remainingPct: 100,
            tp1Hit: false,
            tp2Hit: false,
            tp3Hit: false,
            tpGagal: false,
            holdSince: Date.now()
          };
          runtime.slots[exName] = arr;
          runtime.totalBuys += 1;
          runtime.boughtSymbols.push(pair);
          if (!runtime.selectedAsset) runtime.selectedAsset = pair;
          appendCandlePoint(pair, entryPx);
          pushHistory({
            type: "BELI",
            pair,
            beliHarga: entryPx,
            jualHold: `TAHAN (${exName})`,
            untungRugi: 0
          });
          pushLog(exName, `${config.liveTradingEnabled ? "LIVE BUY" : "GUARD BUY"} ${pair} modal ${modalUSDT} USDT @ ${entryPx}`);
          break;
        } catch (err) {
          pushLog(exName, `Gagal eksekusi BELI ${pair}: ${err.message}`);
        }
      }
    }

    // 3. Update harga live & evaluasi TP1 -> TP2 -> TP3 serta SL pada slot aktif
    for (const exName of FIXED_EXCHANGES) {
      const cfgEx = config.exchanges[exName.toLowerCase()];
      const arr = runtime.slots[exName] || [null, null];
      for (let i = 0; i < 2; i++) {
        const sl = arr[i];
        if (!sl || !sl.symbol) continue;

        let livePx = null;
        try {
          livePx = await fetchLiveSpotPrice(exName, sl.symbol);
        } catch (_) {
          livePx = numOr(sl.hargaLive, numOr(sl.hargaBeli, 0));
        }
        if (!livePx || livePx <= 0) continue;

        appendCandlePoint(sl.symbol, livePx);
        const entryPx = numOr(sl.hargaBeli, livePx);
        const remModal = numOr(sl.remainingModalUSDT, numOr(sl.modalUSDT, config.trading.orderAmountUSDT));
        const remPct = numOr(sl.remainingPct, 100);
        const nextPct = entryPx > 0 ? Number((((livePx - entryPx) / entryPx) * 100).toFixed(2)) : 0;
        const currentFloatingUsdt = Number(((remModal * nextPct) / 100).toFixed(2));

        sl.hargaLive = livePx;
        sl.pnlLivePct = nextPct;
        sl.pnlLive = currentFloatingUsdt;

        // SL menutup seluruh sisa posisi
        if (config.trading.slEnabled && nextPct <= config.trading.slPct) {
          try {
            const remQty = numOr(sl.remainingQty, numOr(sl.jumlahTerbeli, 0));
            await executeLiveSpotOrder(exName, cfgEx, {
              symbol: sl.symbol,
              side: "SELL",
              quoteOrderQty: 0,
              baseQty: remQty
            });
            sl.tpGagal = false;
            recordRealizedReward(sl.symbol, currentFloatingUsdt);
            pushHistory({
              type: "SL",
              pair: sl.symbol,
              beliHarga: entryPx,
              jualHold: `SL (${nextPct}% • Tutup ${remPct.toFixed(0)}%)`,
              untungRugi: currentFloatingUsdt
            });
            pushLog(exName, `SL kena pada ${sl.symbol}: tutup 100% sisa (${currentFloatingUsdt} USDT)`);
            arr[i] = null;
            continue;
          } catch (err) {
            sl.tpGagal = true;
            pushLog(exName, `Gagal SL ${sl.symbol}: ${err.message}`);
            continue;
          }
        }

        // TP1 -> TP2 -> TP3 secara bertahap sesuai sisa posisi
        const t = config.trading;
        const tiers = [
          { flag: "tp1Hit", pct: t.tp1Pct, sellPct: t.tp1SellPct, label: "TP1" },
          { flag: "tp2Hit", pct: t.tp2Pct, sellPct: t.tp2SellPct, label: "TP2" },
          { flag: "tp3Hit", pct: t.tp3Pct, sellPct: t.tp3SellPct, label: "TP3" }
        ];

        let closedAll = false;
        for (const tier of tiers) {
          const curRemPct = numOr(sl.remainingPct, 0);
          const curRemModal = numOr(sl.remainingModalUSDT, 0);
          if (!sl[tier.flag] && nextPct >= tier.pct && curRemPct > 0 && tier.sellPct > 0) {
            const sellFraction = Math.max(0, Math.min(1, tier.sellPct / 100));
            const soldModal = Number((curRemModal * sellFraction).toFixed(4));
            const soldQty = Number((numOr(sl.remainingQty, numOr(sl.jumlahTerbeli, 0)) * sellFraction).toFixed(6));
            const realized = Number(((soldModal * nextPct) / 100).toFixed(2));
            const nextRemPct = Number(Math.max(0, curRemPct * (1 - sellFraction)).toFixed(4));
            const nextRemModal = Number(Math.max(0, curRemModal - soldModal).toFixed(4));
            const nextRemQty = Number(Math.max(0, numOr(sl.remainingQty, numOr(sl.jumlahTerbeli, 0)) - soldQty).toFixed(6));

            try {
              await executeLiveSpotOrder(exName, cfgEx, {
                symbol: sl.symbol,
                side: "SELL",
                quoteOrderQty: 0,
                baseQty: soldQty
              });
              sl[tier.flag] = true;
              sl.tpGagal = false;
              sl.remainingPct = nextRemPct;
              sl.remainingModalUSDT = nextRemModal;
              sl.remainingQty = nextRemQty;
              sl.pnlLive = Number(((nextRemModal * nextPct) / 100).toFixed(2));
              recordRealizedReward(sl.symbol, realized);
              pushHistory({
                type: "TP",
                pair: sl.symbol,
                beliHarga: entryPx,
                jualHold: `${tier.label} (${tier.sellPct}% • Sisa ${nextRemPct.toFixed(0)}%)`,
                untungRugi: realized
              });
              pushLog(exName, `${tier.label} ${sl.symbol}: jual ${tier.sellPct}% sisa (+${realized} USDT), sisa ${nextRemPct.toFixed(0)}%`);
              if (nextRemPct <= 0.0001 || nextRemQty <= 0) {
                arr[i] = null;
                closedAll = true;
                break;
              }
            } catch (err) {
              sl.tpGagal = true;
              pushLog(exName, `Gagal ${tier.label} ${sl.symbol}: ${err.message}`);
              break;
            }
          }
        }
        if (closedAll) continue;
      }
      runtime.slots[exName] = arr;
    }

    if (runtime.selectedAsset) {
      try {
        const selPx = await fetchLiveSpotPrice("BINANCE", runtime.selectedAsset);
        if (selPx && selPx > 0) {
          appendCandlePoint(runtime.selectedAsset, selPx);
        }
      } catch (_) {}
      runtime.candles = Array.isArray(runtime.candlesByAsset[runtime.selectedAsset])
        ? runtime.candlesByAsset[runtime.selectedAsset]
        : [];
    } else {
      runtime.candles = [];
    }

    const totalPnlNow = FIXED_EXCHANGES.reduce((sum, exName) => {
      const arr = Array.isArray(runtime.slots[exName]) ? runtime.slots[exName] : [];
      return sum + arr.reduce((sSum, sl) => sSum + (sl && sl.symbol ? numOr(sl.pnlLive, 0) : 0), 0);
    }, 0);

    runtime.pnlHistory.push(Number(totalPnlNow.toFixed(2)));
    if (runtime.pnlHistory.length > MAX_PNL_POINTS) {
      runtime.pnlHistory = runtime.pnlHistory.slice(-MAX_PNL_POINTS);
    }
    atomicWriteJson(STATE_FILE, runtime);
  } catch (err) {
    pushLog("ERROR", `Tick error: ${err && err.message ? err.message : String(err)}`);
  } finally {
    isTicking = false;
  }
}

function isAuthorized(req) {
  if (!API_TOKEN) return true;
  const headerToken = String(req.headers["x-api-token"] || "").trim();
  return headerToken === API_TOKEN;
}

function sendJson(res, statusCode, payload) {
  const body = JSON.stringify(payload);
  res.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, x-api-token"
  });
  res.end(body);
}

const server = http.createServer((req, res) => {
  if (req.method === "OPTIONS") {
    res.writeHead(204, {
      "Access-Control-Allow-Origin": "*",
      "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type, x-api-token"
    });
    return res.end();
  }

  const reqUrl = new URL(req.url || "/", `http://${req.headers.host || "localhost"}`);

  if (req.method === "GET" && reqUrl.pathname === "/") {
    if (fs.existsSync(PUBLIC_HTML)) {
      const html = fs.readFileSync(PUBLIC_HTML, "utf8");
      res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
      return res.end(html);
    }
    return sendJson(res, 200, { ok: true, service: "BOT SNIPER 6 Live Brain" });
  }

  if (!isAuthorized(req)) {
    return sendJson(res, 401, { ok: false, error: "401 Unauthorized - Token tidak cocok" });
  }

  if (req.method === "GET" && reqUrl.pathname === "/api/state") {
    return sendJson(res, 200, buildStatePayload());
  }

  if (req.method === "POST" && reqUrl.pathname === "/api/config") {
    let rawBody = "";
    req.on("data", (chunk) => {
      rawBody += chunk;
      if (rawBody.length > 1024 * 256) {
        req.destroy();
      }
    });
    req.on("end", () => {
      try {
        const parsed = rawBody ? JSON.parse(rawBody) : {};
        applyConfigPatch(parsed);
        return sendJson(res, 200, { ok: true, state: buildStatePayload() });
      } catch (err) {
        return sendJson(res, 400, {
          ok: false,
          error: err && err.message ? err.message : "Bad request"
        });
      }
    });
    return;
  }

  return sendJson(res, 404, { ok: false, error: "Not found" });
});

process.on("uncaughtException", (err) => {
  pushLog("FATAL", `Uncaught exception: ${err.message}`);
  try { atomicWriteJson(STATE_FILE, runtime); } catch (_) {}
});

process.on("unhandledRejection", (reason) => {
  pushLog("FATAL", `Unhandled rejection: ${String(reason)}`);
});

ensureDir(DATA_DIR);
pushLog("LIVE", `BOT SNIPER 6 otak LIVE V2 aktif di ${HOST}:${PORT} (Order Live: ${config.liveTradingEnabled ? "AKTIF" : "GUARD"})`);
atomicWriteJson(STATE_FILE, runtime);

server.listen(PORT, HOST, () => {
  console.log(`[BOT SNIPER 6] LIVE Brain V2 listening on http://${HOST}:${PORT}`);
});

setInterval(brainTick, 5000);
brainTick();
