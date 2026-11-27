<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  import { onDestroy, onMount } from "svelte";
  import { api, on, type Strategy, type StrategyRecord } from "../lib/api";
  import { app, t, num, saveSettings, toast, errorMessage } from "../lib/store.svelte";
  import Icon from "../components/Icon.svelte";
  import Segmented from "../components/Segmented.svelte";
  import InfoBar from "../components/InfoBar.svelte";

  let list = $state<Strategy[]>([]);
  let skipped = $state<Record<string, string>>({});
  let records = $state<Record<string, StrategyRecord>>({});
  let order = $state<string[]>([]);
  let filter = $state<"all" | "masque-h3" | "masque-h2" | "wireguard">("all");

  let scanning = $state(false);
  let total = $state(0);
  let done = $state(0);
  let okCount = $state(0);
  let testing = $state<Record<string, boolean>>({});
  let live = $state<Record<string, { ok: boolean; ms?: number; err?: string }>>({});
  let summary = $state("");

  async function load() {
    const [s, r] = await Promise.all([api.strategies(), api.results()]);
    list = s.runnable ?? [];
    skipped = s.skipped ?? {};
    records = r.results ?? {};
    order = r.order ?? [];
  }

  let off: (() => void) | undefined;
  onMount(() => {
    void load();
    off = on<string>("rahyab:event", (raw) => {
      let e: any;
      try { e = JSON.parse(raw); } catch { return; }
      if (e.type === "test_ok" || e.type === "test_fail") {
        const ok = e.type === "test_ok";
        const ms = ok ? parseInt(String(e.message ?? "")) : undefined;
        live[e.strategy] = { ok, ms: Number.isFinite(ms) ? ms : undefined, err: ok ? undefined : e.message };
        testing[e.strategy] = false;
        done++;
        if (ok) okCount++;
      }
    });
  });
  onDestroy(() => off?.());

  const shown = $derived(filter === "all" ? list : list.filter((s) => s.transport === filter));
  // Known-good first (in the core's order), then the catalog order.
  const sorted = $derived.by(() => {
    const rank = new Map(order.map((id, i) => [id, i]));
    return [...shown].sort((a, b) => (rank.get(a.id) ?? 1e6) - (rank.get(b.id) ?? 1e6));
  });

  async function scan(quick: boolean, ids?: string[]) {
    if (app.state.state !== "stopped") {
      toast(t("scan_disconnect_first"));
      return;
    }
    scanning = true;
    summary = "";
    done = 0;
    okCount = 0;
    const targets = ids ? list.filter((s) => ids.includes(s.id)) : filter === "all" ? list : shown;
    total = quick && !ids ? Math.min(targets.length, 12) : targets.length;
    for (const s of targets) testing[s.id] = true;
    try {
      const opts: any = { quick: quick && !ids, confirm: true };
      if (ids) opts.ids = ids;
      else if (filter !== "all") opts.transports = [filter];
      await api.scan(opts);
      if (!ids) summary = okCount > 0 ? t("scan_done", { n: okCount }) : t("scan_none_ok");
    } catch (e) {
      const m = errorMessage(e);
      if (!/cancel/i.test(m)) toast(m);
    } finally {
      scanning = false;
      testing = {};
      await load();
    }
  }

  async function stop() {
    await api.cancelScan();
  }

  function pick(id: string) {
    void saveSettings({ strategy: id });
  }

  function trName(tr: string) {
    return tr === "masque-h3" ? "HTTP/3" : tr === "masque-h2" ? "HTTP/2" : tr === "wireguard" ? "WireGuard" : tr;
  }

  async function clear() {
    await api.clearResults(false);
    live = {};
    await load();
  }
</script>

<header class="head">
  <div>
    <h1 class="title">{t("strategies_title")}</h1>
    <p class="muted desc">{t("strategies_desc")}</p>
  </div>
</header>

<div class="toolbar">
  {#if scanning}
    <button class="btn" onclick={stop}><Icon name="stop" size={14} />{t("scan_stop")}</button>
    <span class="progress">
      <span class="progress-ring"></span>
      {t("scan_running", { done, total: Math.max(total, done) })}
    </span>
  {:else}
    <button class="btn accent" onclick={() => scan(true)}><Icon name="rocket" size={16} />{t("scan_quick")}</button>
    <button class="btn" onclick={() => scan(false)}><Icon name="play" size={14} />{t("scan_full")}</button>
    <span class="spacer"></span>
    <button class="btn subtle" onclick={clear}><Icon name="trash" size={16} />{t("clear_results")}</button>
  {/if}
</div>
{#if scanning}
  <div class="bar"><span style:width="{total ? Math.min(100, (done / total) * 100) : 0}%"></span></div>
{/if}
{#if summary}
  <div class="sum"><InfoBar kind={okCount ? "success" : "warning"} ondismiss={() => (summary = "")}>{summary}</InfoBar></div>
{/if}

<div class="filters">
  <Segmented
    value={filter}
    onchange={(v) => (filter = v)}
    options={[
      { value: "all", label: t("filter_all") },
      { value: "masque-h3", label: "HTTP/3" },
      { value: "masque-h2", label: "HTTP/2" },
      { value: "wireguard", label: "WireGuard" },
    ]}
  />
</div>

<div class="group" role="radiogroup">
  <label class="row pick" class:sel={!app.settings?.strategy}>
    <input type="radio" name="strategy" checked={!app.settings?.strategy} onchange={() => pick("")} />
    <span class="radio"></span>
    <div class="text">
      <div class="body-strong">{t("strategy_auto")}</div>
      <div class="caption">{t("strategy_auto_desc")}</div>
    </div>
    <span class="badge accent"><Icon name="bolt" size={12} />{t("auto")}</span>
  </label>
  {#each sorted as s (s.id)}
    {@const r = records[s.id]}
    {@const l = live[s.id]}
    <label class="row pick" class:sel={app.settings?.strategy === s.id}>
      <input type="radio" name="strategy" checked={app.settings?.strategy === s.id} onchange={() => pick(s.id)} />
      <span class="radio"></span>
      <div class="text">
        <div class="name ltr-auto">{s.name}</div>
        <div class="caption ltr mono id">{s.id}</div>
      </div>
      <span class="badge">{trName(s.transport)}</span>
      {#if testing[s.id]}
        <span class="badge"><span class="progress-ring small"></span>{t("strategy_testing")}</span>
      {:else if l}
        <span class="badge {l.ok ? 'ok' : 'fail'}" title={l.err ?? ""}>
          {l.ok ? (l.ms ? t("strategy_works", { ms: l.ms }) : t("strategy_confirmed")) : t("strategy_failed")}
        </span>
      {:else if r && r.ok > 0 && r.consec_fail === 0}
        <span class="badge ok">
          {#if r.confirmed}<Icon name="check" size={12} stroke={2.2} />{/if}
          {r.avg_ms ? t("strategy_works", { ms: Math.round(r.avg_ms) }) : t("strategy_confirmed")}
        </span>
      {:else if r && r.fail > 0}
        <span class="badge fail" title={r.last_error ?? ""}>{t("strategy_failed")}</span>
      {:else}
        <span class="badge">{t("strategy_untested")}</span>
      {/if}
      <button
        class="btn subtle icon"
        title={t("scan_quick")}
        aria-label="test {s.name}"
        disabled={scanning}
        onclick={(e) => { e.preventDefault(); void scan(false, [s.id]); }}
      ><Icon name="play" size={14} /></button>
    </label>
  {/each}
</div>

{#if Object.keys(skipped).length}
  <details class="skipped">
    <summary class="caption">{t("strategy_skipped")} ({num(Object.keys(skipped).length)})</summary>
    <div class="card flat">
      {#each Object.entries(skipped) as [id, why] (id)}
        <div class="skip-row"><span class="ltr mono">{id}</span><span class="caption ltr">{why}</span></div>
      {/each}
    </div>
  </details>
{/if}

<style>
  .head { margin-bottom: 18px; }
  .desc { margin-top: 4px; max-width: 640px; }
  .toolbar { display: flex; align-items: center; gap: 8px; margin-bottom: 10px; }
  .spacer { flex: 1; }
  .progress { display: inline-flex; align-items: center; gap: 10px; color: var(--text-2); margin-inline-start: 6px; }
  .bar { height: 3px; border-radius: 2px; background: var(--subtle-hover); overflow: hidden; margin-bottom: 12px; }
  .bar span { display: block; height: 100%; background: var(--accent); border-radius: 2px; transition: width 0.3s; }
  .sum { margin-bottom: 12px; }
  .filters { margin: 6px 0 12px; }
  .pick { cursor: default; min-height: 60px; gap: 14px; }
  .pick:hover { background: var(--card-hover); }
  .pick input { position: absolute; opacity: 0; pointer-events: none; }
  .radio {
    width: 20px; height: 20px; border-radius: 50%; flex: none;
    border: 1px solid var(--text-2); background: var(--control); position: relative;
  }
  .pick.sel .radio { border: none; background: var(--accent); }
  .pick.sel .radio::after {
    content: ""; position: absolute; inset: 5px; border-radius: 50%; background: var(--on-accent);
  }
  .pick input:focus-visible + .radio { outline: 2px solid var(--text); outline-offset: 2px; }
  .name { font-weight: 500; }
  .id { font-size: 11.5px; text-align: start; color: var(--text-3); }
  .ltr-auto { unicode-bidi: plaintext; text-align: start; }
  .progress-ring.small { width: 12px; height: 12px; border-width: 2px; }
  .skipped { margin-top: 16px; }
  .skipped summary { cursor: default; padding: 4px 2px; }
  .skip-row { display: flex; justify-content: space-between; gap: 12px; padding: 6px 0; border-bottom: 1px solid var(--stroke); }
  .skip-row:last-child { border-bottom: none; }
</style>
