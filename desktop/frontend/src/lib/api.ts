// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors
//
// Typed wrapper around the Go Backend service (main.Backend). Outside the
// Wails webview (plain `vite dev` in a browser) a small mock answers instead,
// so the UI can be designed without Windows.

import { Call, Events, Browser, Clipboard } from "@wailsio/runtime";
import { mock } from "./mock";

export interface Settings {
  mode: "proxy" | "tun";
  protocol: "auto" | "h3" | "h2" | "wg";
  strategy: string;
  split: "none" | "ir" | "custom";
  customRules: string;
  ipv6: boolean;
  systemProxy: boolean;
  socksPort: number;
  theme: "system" | "light" | "dark";
  lang: "fa" | "en";
  connectOnStart: boolean;
  autostart: boolean;
  tosAccepted: boolean;
}

export interface State {
  state: "stopped" | "connecting" | "connected" | "reconnecting" | "stopping";
  phase?: string;
  mode: "proxy" | "tun";
  strategy?: string;
  transport?: string;
  endpoint?: string;
  since?: number;
  rx: number;
  tx: number;
  socks?: string;
  http?: string;
  error?: string;
}

export interface Info {
  version: string;
  coreVersion: string;
  catalogVersion: number;
  dataDir: string;
  tunSupported: boolean;
  os: string;
  helperInstalled: boolean;
  proxySupported: boolean;
  network: string;
  caps: string;
  sourceUrl: string;
}

export interface Rival {
  name: string;
  kind: "dpi" | "vpn" | "proxy";
  process: string;
}

export interface Strategy {
  id: string;
  name: string;
  transport: string;
  tags?: string[];
  custom?: boolean;
  steps?: string;
}

export interface StrategyRecord {
  ok: number;
  fail: number;
  consec_fail: number;
  last_ok?: string;
  last_fail?: string;
  last_error?: string;
  avg_ms?: number;
  endpoint?: string;
  confirmed: boolean;
}

export interface CoreEvent {
  type: string;
  strategy?: string;
  endpoint?: string;
  message?: string;
  time?: string;
}

export interface DiagCheck {
  name: string;
  target: string;
  ok: boolean;
  ms?: number;
  detail?: string;
  verdict?: string;
}

export interface DiagReport {
  time: string;
  core: string;
  os: string;
  network: string;
  checks: DiagCheck[];
  best_strategies?: string[];
  summary: string[];
}

// The runtime defines window._wails everywhere, so detect the host instead:
// WebView2 on Windows, WebKit message handlers on macOS/Linux.
export const inWails =
  typeof window !== "undefined" &&
  (location.hostname === "wails.localhost" ||
    location.protocol === "wails:" ||
    !!(window as any).chrome?.webview ||
    !!(window as any).webkit?.messageHandlers?.external);

const svc = "main.Backend.";

function call<T>(method: string, ...args: any[]): Promise<T> {
  if (!inWails) return mock.call(method, ...args) as Promise<T>;
  return Call.ByName(svc + method, ...args) as Promise<T>;
}

const parse = <T>(s: string): T => JSON.parse(s || "null") as T;

export const api = {
  getState: () => call<State>("GetState"),
  getSettings: () => call<Settings>("GetSettings"),
  saveSettings: (s: Settings) => call<Settings>("SaveSettings", s),
  getInfo: () => call<Info>("GetInfo"),
  logs: () => call<string[]>("Logs"),
  logFile: () => call<string>("LogFile"),
  showLogFile: () => call<void>("ShowLogFile"),
  connect: () => call<void>("Connect"),
  disconnect: () => call<void>("Disconnect"),
  strategies: async () =>
    parse<{ runnable: Strategy[]; skipped: Record<string, string> | null }>(await call<string>("Strategies")),
  results: async () =>
    parse<{ network: string; order: string[] | null; results: Record<string, StrategyRecord> }>(
      await call<string>("Results"),
    ),
  clearResults: (all: boolean) => call<void>("ClearResults", all),
  scan: async (opts: object) => parse<any[]>(await call<string>("Scan", JSON.stringify(opts))),
  cancelScan: () => call<void>("CancelScan"),
  diagnose: async () => parse<DiagReport>(await call<string>("Diagnose")),
  rivals: () => call<Rival[]>("Rivals"),
  account: async () => parse<Record<string, any>>(await call<string>("Account")),
  setLicense: (k: string) => call<void>("SetLicense", k),
  resetAccount: () => call<void>("ResetAccount"),
  updateCatalog: () => call<string>("UpdateCatalog"),
  installHelper: () => call<void>("InstallHelper"),
  uninstallHelper: () => call<void>("UninstallHelper"),
};

export function on<T>(name: string, cb: (data: T) => void): () => void {
  if (!inWails) return mock.on(name, cb);
  return Events.On(name, (e: any) => cb(e.data as T));
}

export function openURL(url: string) {
  if (inWails) void Browser.OpenURL(url);
  else window.open(url, "_blank", "noopener");
}

export async function copyText(text: string) {
  if (inWails) await Clipboard.SetText(text);
  else await navigator.clipboard?.writeText(text);
}

/** Error text from a rejected Wails call. */
export function errText(e: unknown): string {
  if (e == null) return "";
  if (typeof e === "string") return e;
  const m = (e as any).message ?? String(e);
  try {
    const j = JSON.parse(m);
    return j.message ?? m;
  } catch {
    return m;
  }
}
