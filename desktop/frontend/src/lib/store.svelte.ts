// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 The Rahyab Authors

import { api, on, errText, type Info, type Rival, type Settings, type State } from "./api";
import { dict, type Key } from "./i18n";

export type Page = "home" | "strategies" | "settings" | "logs" | "about";

export const app = $state({
  ready: false,
  page: "home" as Page,
  state: { state: "stopped", mode: "proxy", rx: 0, tx: 0 } as State,
  settings: null as Settings | null,
  info: null as Info | null,
  rivals: [] as Rival[],
  rivalsDismissed: false,
  logs: [] as string[],
  events: [] as string[],
  toast: "" as string,
  dark: false,
  // Last measured rates (bytes/s), derived from successive state pushes.
  rxRate: 0,
  txRate: 0,
});

let toastTimer: ReturnType<typeof setTimeout> | undefined;
export function toast(msg: string) {
  app.toast = msg;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (app.toast = ""), 3200);
}

export function lang(): "fa" | "en" {
  return app.settings?.lang ?? "fa";
}

/** Translate with {placeholders}. */
export function t(key: Key, vars?: Record<string, string | number>): string {
  let s: string = dict[lang()][key] ?? dict.fa[key] ?? key;
  if (vars) for (const [k, v] of Object.entries(vars)) s = s.replaceAll(`{${k}}`, typeof v === "number" ? num(v) : v);
  return s;
}

export function num(n: number, digits = 0): string {
  return new Intl.NumberFormat(lang() === "fa" ? "fa-IR" : "en-US", {
    maximumFractionDigits: digits,
    minimumFractionDigits: digits,
  }).format(n);
}

export function bytes(n: number): string {
  const unitsFa = ["بایت", "کیلوبایت", "مگابایت", "گیگابایت", "ترابایت"];
  const unitsEn = ["B", "KB", "MB", "GB", "TB"];
  const units = lang() === "fa" ? unitsFa : unitsEn;
  let i = 0;
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024;
    i++;
  }
  return `${num(n, i === 0 ? 0 : n < 10 ? 2 : 1)} ${units[i]}`;
}

export function rate(n: number): string {
  return bytes(n) + (lang() === "fa" ? "/ثانیه" : "/s");
}

export function duration(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  const p = (x: number) => num(x).padStart(2, lang() === "fa" ? "۰" : "0");
  return h > 0 ? `${num(h)}:${p(m)}:${p(sec)}` : `${p(m)}:${p(sec)}`;
}

/** Human message for backend errors that carry a code. */
export function errorMessage(e: unknown): string {
  const m = errText(e);
  if (m.includes("tos-not-accepted")) return t("err_tos");
  if (m.includes("helper-not-installed")) return t("helper_title");
  if (m.includes("administrator permission was not granted")) return t("helper_cancelled");
  return m;
}

let last = { t: 0, rx: 0, tx: 0 };
function applyState(s: State) {
  const now = performance.now();
  if (s.state === "connected" && last.t > 0 && now > last.t) {
    const dt = (now - last.t) / 1000;
    app.rxRate = Math.max(0, (s.rx - last.rx) / dt);
    app.txRate = Math.max(0, (s.tx - last.tx) / dt);
  } else if (s.state !== "connected") {
    app.rxRate = app.txRate = 0;
  }
  last = { t: now, rx: s.rx, tx: s.tx };
  app.state = s;
}

export async function saveSettings(patch: Partial<Settings>) {
  if (!app.settings) return;
  const next = { ...app.settings, ...patch };
  app.settings = next; // optimistic
  try {
    app.settings = await api.saveSettings(next);
  } catch (e) {
    toast(errorMessage(e));
    app.settings = await api.getSettings();
  }
}

export async function refreshInfo() {
  app.info = await api.getInfo();
}

export async function refreshRivals() {
  try {
    app.rivals = await api.rivals();
  } catch {
    app.rivals = [];
  }
}

export async function init() {
  on<State>("rahyab:state", applyState);
  on<string>("rahyab:log", (line) => {
    app.logs.push(line);
    if (app.logs.length > 2000) app.logs.splice(0, 500);
  });
  on<string>("rahyab:event", (ev) => {
    app.events.push(ev);
    if (app.events.length > 500) app.events.splice(0, 100);
  });
  const [st, settings, info, logs] = await Promise.all([api.getState(), api.getSettings(), api.getInfo(), api.logs()]);
  applyState(st);
  app.settings = settings;
  app.info = info;
  app.logs = logs ?? [];
  void refreshRivals();
  setInterval(refreshRivals, 15000);
  app.ready = true;
}
