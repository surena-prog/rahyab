// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors
//
// Browser-only stand-in for the Go backend (UI development / screenshots).

type CB = (d: any) => void;
const listeners: Record<string, CB[]> = {};
const emit = (n: string, d: any) => (listeners[n] || []).forEach((cb) => cb(d));
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

const params = new URLSearchParams(typeof location !== "undefined" ? location.search : "");

let settings: any = {
  mode: "proxy", protocol: "auto", strategy: "", split: "ir", customRules: "", ipv6: false,
  systemProxy: true, socksPort: 10808, theme: params.get("theme") || "system", lang: params.get("lang") || "fa",
  connectOnStart: false, autostart: false, tosAccepted: params.get("onboarding") !== "1",
};
let state: any = { state: "stopped", mode: "proxy", rx: 0, tx: 0 };
let timer: any;

const strategies = [
  { id: "h3-plain", name: "MASQUE HTTP/3", transport: "masque-h3", tags: ["ir"] },
  { id: "h3-fake-initial", name: "HTTP/3 + Fake QUIC Initial", transport: "masque-h3", tags: ["ir"] },
  { id: "h3-udplen", name: "HTTP/3 + UDP length", transport: "masque-h3", tags: ["ir"] },
  { id: "h2-tlsrec", name: "HTTP/2 + TLS record split", transport: "masque-h2", tags: ["ir"] },
  { id: "h2-multisplit", name: "HTTP/2 + multisplit", transport: "masque-h2", tags: ["ir"] },
  { id: "wg-decoy", name: "WireGuard + decoys", transport: "wireguard", tags: ["ir"] },
];
const results: any = {
  "h2-tlsrec": { ok: 6, fail: 0, consec_fail: 0, avg_ms: 182, confirmed: true, endpoint: "162.159.198.2:443" },
  "h3-fake-initial": { ok: 3, fail: 1, consec_fail: 0, avg_ms: 240, confirmed: true, endpoint: "162.159.198.1:4500" },
  "h3-plain": { ok: 0, fail: 4, consec_fail: 4, last_error: "timeout", confirmed: false },
};

function connected() {
  state = {
    state: "connected", mode: settings.mode, strategy: "h2-tlsrec", transport: "masque-h2",
    endpoint: "162.159.198.2:443", since: Date.now() - 754_000, rx: 48_300_000, tx: 3_100_000,
    socks: settings.mode === "proxy" ? "127.0.0.1:10808" : undefined,
    http: settings.mode === "proxy" ? "127.0.0.1:10880" : undefined,
  };
  emit("rahyab:state", state);
  clearInterval(timer);
  timer = setInterval(() => {
    state = { ...state, rx: state.rx + 180_000 + Math.random() * 400_000, tx: state.tx + 20_000 };
    emit("rahyab:state", state);
  }, 1000);
}

if (params.get("state") === "connected") setTimeout(connected, 0);

const handlers: Record<string, (...a: any[]) => any> = {
  GetState: () => state,
  GetSettings: () => settings,
  SaveSettings: (s: any) => (settings = { ...s }),
  GetInfo: () => ({
    version: "0.2.0-preview", coreVersion: "0.2.0", catalogVersion: 0, dataDir: "C:\\Users\\you\\AppData\\Roaming\\Rahyab",
    tunSupported: true, os: params.get("os") || "windows", helperInstalled: params.get("helper") === "1", proxySupported: true, network: "Wi-Fi", caps: "{}", sourceUrl: "",
  }),
  LogFile: () => "C:\\Users\\me\\AppData\\Roaming\\Rahyab\\rahyab.log",
  ShowLogFile: () => undefined,
  Logs: () => ["20:14:02 system proxy -> http://127.0.0.1:10880/proxy.pac", "20:14:01 [connected] h2-tlsrec 162.159.198.2:443"],
  Connect: async () => {
    if (!settings.tosAccepted) throw new Error("tos-not-accepted");
    for (const phase of ["preparing", "registering", "connecting"]) {
      state = { state: "connecting", phase, mode: settings.mode, rx: 0, tx: 0 };
      emit("rahyab:state", state);
      await sleep(700);
    }
    connected();
  },
  Disconnect: () => {
    clearInterval(timer);
    state = { state: "stopped", mode: settings.mode, rx: 0, tx: 0 };
    emit("rahyab:state", state);
  },
  Strategies: () => JSON.stringify({ runnable: strategies, skipped: { "raw-fake-ttl": "needs administrator (raw engine)" } }),
  Results: () => JSON.stringify({ network: "a1b2c3", order: ["h2-tlsrec", "h3-fake-initial"], results }),
  ClearResults: () => {},
  Scan: async () => {
    for (const s of strategies) {
      emit("rahyab:event", JSON.stringify({ type: "test_start", strategy: s.id }));
      await sleep(500);
      const ok = s.id !== "h3-plain";
      emit("rahyab:event", JSON.stringify({ type: ok ? "test_ok" : "test_fail", strategy: s.id, message: ok ? "210ms confirmed=true" : "timeout" }));
    }
    return "[]";
  },
  CancelScan: () => {},
  Diagnose: async () => {
    await sleep(1500);
    return JSON.stringify({
      time: new Date().toISOString(), core: "0.2.0", os: "windows/amd64", network: "a1b2c3",
      checks: [
        { name: "dns", target: "twitter.com", ok: false, verdict: "dns_poisoned", detail: "10.10.34.36" },
        { name: "tls_api", target: "api.cloudflareclient.com", ok: true, ms: 210 },
        { name: "quic", target: "162.159.198.1:443", ok: false, verdict: "timeout" },
        { name: "tls_masque_h2", target: "162.159.198.2:443", ok: true, ms: 190 },
        { name: "wireguard", target: "162.159.192.1:2408", ok: true, ms: 160 },
      ],
      summary: ["DNS is poisoned: names resolve to the block page.", "QUIC to WARP is blocked; HTTP/2 works."],
    });
  },
  Rivals: () => (params.get("rivals") === "1" ? [{ name: "GoodbyeDPI", kind: "dpi", process: "goodbyedpi.exe" }] : []),
  Account: () => JSON.stringify({ masque: { device_id: "3f6c…9a1e", enrolled: true, ipv4: "172.16.0.2", ipv6: "2606:4700:110::2" } }),
  SetLicense: () => {},
  ResetAccount: () => {},
  UpdateCatalog: () => { throw new Error("no update URLs configured"); },
  InstallHelper: async () => { await sleep(800); },
  UninstallHelper: () => {},
};

export const mock = {
  async call(method: string, ...args: any[]) {
    await sleep(30);
    const h = handlers[method];
    if (!h) throw new Error("mock: no " + method);
    return h(...args);
  },
  on(name: string, cb: CB) {
    (listeners[name] ||= []).push(cb);
    return () => (listeners[name] = listeners[name].filter((x) => x !== cb));
  },
};
