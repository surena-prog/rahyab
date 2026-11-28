<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  import { onDestroy } from "svelte";
  import { api, copyText } from "../lib/api";
  import { app, t, bytes, rate, duration, errorMessage, saveSettings, refreshInfo, toast } from "../lib/store.svelte";
  import Icon from "../components/Icon.svelte";
  import Khatam from "../components/Khatam.svelte";
  import Segmented from "../components/Segmented.svelte";
  import InfoBar from "../components/InfoBar.svelte";
  import Toggle from "../components/Toggle.svelte";
  import Select from "../components/Select.svelte";

  let now = $state(Date.now());
  const tick = setInterval(() => (now = Date.now()), 1000);
  onDestroy(() => clearInterval(tick));

  let installing = $state(false);
  let lastError = $state("");

  const st = $derived(app.state);
  const s = $derived(app.settings!);
  const busy = $derived(st.state === "connecting" || st.state === "reconnecting" || st.state === "stopping");
  const on = $derived(st.state === "connected");
  const needHelper = $derived(s.mode === "tun" && app.info && !app.info.helperInstalled);
  const errorShown = $derived(st.state === "stopped" ? st.error || lastError : "");

  const statusLine = $derived.by(() => {
    if (st.state === "connecting" && st.phase) return t(`phase_${st.phase}` as any) || t("state_connecting");
    if (on) return [st.strategy, transportName(st.transport)].filter(Boolean).join(" · ");
    if (st.state === "stopped") return t("click_connect");
    return "";
  });

  function transportName(tr?: string) {
    switch (tr) {
      case "masque-h3": return "HTTP/3";
      case "masque-h2": return "HTTP/2";
      case "wireguard": return "WireGuard";
    }
    return tr ?? "";
  }

  async function toggle() {
    lastError = "";
    if (st.state === "stopped") {
      try {
        await api.connect();
      } catch (e) {
        const m = errorMessage(e);
        if (m !== "cancelled") lastError = m;
      }
    } else {
      await api.disconnect();
    }
  }

  async function install() {
    installing = true;
    try {
      await api.installHelper();
      await refreshInfo();
      toast(t("helper_installed"));
    } catch (e) {
      toast(errorMessage(e));
    } finally {
      installing = false;
    }
  }

  const rivalsVisible = $derived(
    app.rivalsDismissed
      ? []
      : app.rivals.filter((r) => r.kind === "dpi" || (r.kind === "vpn" && s.mode === "tun") || (r.kind === "proxy" && s.mode === "proxy" && s.systemProxy)),
  );

  async function copy(v?: string) {
    if (!v) return;
    await copyText(v);
    toast(t("copied"));
  }
</script>

<div class="bars">
  {#if errorShown}
    <InfoBar kind="error" title={t("err_generic")} ondismiss={() => { lastError = ""; app.state.error = ""; }}>
      <span class="selectable">{errorShown}</span>
    </InfoBar>
  {/if}
  {#if rivalsVisible.length}
    <InfoBar kind="warning" title={t("rivals_title")} ondismiss={() => (app.rivalsDismissed = true)}>
      {#each ["dpi", "vpn", "proxy"] as kind}
        {@const list = rivalsVisible.filter((r) => r.kind === kind)}
        {#if list.length}
          <span class="rival-line">{t(`rivals_${kind}` as any)} <b class="ltr">{list.map((r) => r.name).join("، ")}</b></span>
        {/if}
      {/each}
      <span class="caption rival-note">{t("rivals_note")}</span>
    </InfoBar>
  {/if}
  {#if needHelper}
    <InfoBar kind="info" title={t("helper_title")}>
      {app.info?.tunSupported ? t("helper_body") : (app.info?.os === "darwin" ? t("tun_soon") : t("helper_missing"))}
      {#snippet actions()}
        {#if app.info?.tunSupported}
          <button class="btn accent" onclick={install} disabled={installing}>
            {#if installing}<span class="progress-ring"></span>{:else}<Icon name="shield" size={16} />{/if}
            {t("helper_install")}
          </button>
        {/if}
      {/snippet}
    </InfoBar>
  {/if}
</div>

<section class="hero">
  <button
    class="power {st.state}"
    class:on
    class:busy
    onclick={toggle}
    aria-label={on ? t("disconnect") : t("connect")}
    disabled={st.state === "stopping" || (st.state === "stopped" && !!needHelper)}
  >
    <span class="ring"></span>
    <span class="face">
      {#if on}
        <Khatam size={74} star="var(--on-accent)" route="var(--accent)" />
      {:else}
        <Icon name="power" size={52} stroke={1.8} />
      {/if}
    </span>
  </button>
  <h1 class="title status" class:ok={on}>{t(`state_${st.state}`)}</h1>
  <p class="muted line ltr-mixed">{statusLine || " "}</p>
  {#if on && st.since}
    <p class="timer ltr">{duration(now - st.since)}</p>
  {/if}
</section>

<Segmented
  big
  value={s.mode}
  onchange={(v) => saveSettings({ mode: v })}
  options={[
    { value: "proxy", label: t("mode_proxy"), desc: t("mode_proxy_desc"), icon: "globe" },
    { value: "tun", label: t("mode_tun"), desc: t("mode_tun_desc"), icon: "monitor" },
  ]}
/>
{#if st.state !== "stopped" && st.mode !== s.mode}
  <p class="caption note">{t("mode_change_note")}</p>
{/if}

<div class="stats">
  <div class="card stat">
    <span class="lab"><Icon name="download" size={16} /> {t("stat_download")}</span>
    <span class="big">{on ? rate(app.rxRate) : "—"}</span>
    <span class="caption">{on ? bytes(st.rx) : " "}</span>
  </div>
  <div class="card stat">
    <span class="lab"><Icon name="upload" size={16} /> {t("stat_upload")}</span>
    <span class="big">{on ? rate(app.txRate) : "—"}</span>
    <span class="caption">{on ? bytes(st.tx) : " "}</span>
  </div>
  <div class="card stat">
    <span class="lab"><Icon name="server" size={16} /> {t("stat_server")}</span>
    <span class="big ltr mono-num">{on && st.endpoint ? st.endpoint : "—"}</span>
    <span class="caption">{on ? transportName(st.transport) : " "}</span>
  </div>
</div>

{#if on && st.mode === "proxy" && (st.socks || st.http)}
  <div class="row proxy">
    <span class="icon-wrap"><Icon name="network" /></span>
    <div class="text">
      <div class="body-strong">{t("local_proxy")}</div>
      <div class="caption">{t("local_proxy_desc")}</div>
    </div>
    <div class="addrs">
      {#if st.socks}
        <button class="btn addr" onclick={() => copy(st.socks)} title={t("copy")}>
          <span class="faint">SOCKS5</span><span class="ltr mono">{st.socks}</span><Icon name="copy" size={14} />
        </button>
      {/if}
      {#if st.http}
        <button class="btn addr" onclick={() => copy(st.http)} title={t("copy")}>
          <span class="faint">HTTP</span><span class="ltr mono">{st.http}</span><Icon name="copy" size={14} />
        </button>
      {/if}
    </div>
  </div>
{/if}

<div class="group quick">
  <div class="row">
    <span class="icon-wrap"><Icon name="bolt" /></span>
    <div class="text"><div>{t("settings_protocol")}</div></div>
    <Select
      label={t("settings_protocol")}
      value={s.protocol}
      onchange={(v) => saveSettings({ protocol: v })}
      options={[
        { value: "auto", label: t("proto_auto") },
        { value: "h3", label: t("proto_h3") },
        { value: "h2", label: t("proto_h2") },
        { value: "wg", label: t("proto_wg") },
      ]}
    />
  </div>
  <div class="row">
    <span class="icon-wrap"><Icon name="split" /></span>
    <div class="text">
      <div>{t("split_ir_short")}</div>
      <div class="caption">{t("split_ir_desc")}</div>
    </div>
    <Toggle
      label={t("split_ir_short")}
      checked={s.split === "ir"}
      disabled={s.split === "custom"}
      onchange={(v) => saveSettings({ split: v ? "ir" : "none" })}
    />
  </div>
</div>

<style>
  .bars { display: flex; flex-direction: column; gap: 8px; margin-bottom: 8px; }
  .rival-line { display: block; }
  .rival-note { display: block; margin-top: 2px; }

  .hero { display: flex; flex-direction: column; align-items: center; padding: 18px 0 26px; }
  .power {
    position: relative; width: 168px; height: 168px; border-radius: 50%;
    border: none; padding: 0; background: transparent; cursor: default;
    color: var(--accent); margin-bottom: 18px;
  }
  .power:disabled { opacity: 0.55; }
  .face {
    position: absolute; inset: 10px; border-radius: 50%; display: grid; place-items: center;
    background: var(--card); border: 1px solid var(--stroke-2);
    box-shadow: var(--shadow-lg);
    transition: transform 0.15s cubic-bezier(0.2, 0, 0, 1), background 0.25s, box-shadow 0.25s;
  }
  .power:hover .face { transform: scale(1.025); background: var(--card-hover); }
  .power:active .face { transform: scale(0.985); }
  .ring {
    position: absolute; inset: 0; border-radius: 50%;
    border: 2px solid var(--stroke-2);
    transition: border-color 0.25s;
  }
  .power.busy .ring {
    border: none;
    background: conic-gradient(from 0deg, transparent 0 55%, var(--accent) 80%, var(--saffron) 100%);
    -webkit-mask: radial-gradient(farthest-side, transparent calc(100% - 4px), #000 calc(100% - 3px));
    mask: radial-gradient(farthest-side, transparent calc(100% - 4px), #000 calc(100% - 3px));
    animation: spin 1.1s linear infinite;
  }
  .power.on .face {
    background: radial-gradient(circle at 30% 25%, color-mix(in srgb, var(--accent) 78%, white) 0%, var(--accent) 62%);
    border-color: transparent;
    box-shadow: 0 10px 34px color-mix(in srgb, var(--accent) 45%, transparent), var(--shadow-lg);
    color: var(--on-accent);
  }
  .power.on .ring { border-color: color-mix(in srgb, var(--accent) 35%, transparent); animation: breathe 3.2s ease-in-out infinite; }
  @keyframes breathe { 50% { transform: scale(1.04); opacity: 0.55; } }
  .status { transition: color 0.2s; }
  .status.ok { color: var(--accent-text); }
  .line { margin-top: 2px; min-height: 22px; text-align: center; }
  .timer { margin-top: 4px; font-variant-numeric: tabular-nums; color: var(--text-2); font-size: 15px; letter-spacing: 0.5px; }

  .note { margin: 6px 4px 0; }
  .stats { display: grid; grid-template-columns: repeat(3, 1fr); gap: 8px; margin: 16px 0 8px; }
  .stat { display: flex; flex-direction: column; gap: 2px; padding: 14px 16px; }
  .lab { display: flex; align-items: center; gap: 6px; color: var(--text-2); font-size: 12.5px; }
  .big { font-size: 18px; font-weight: 600; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
  .mono-num { font-size: 15px; font-family: var(--mono); line-height: 27px; text-align: start; }
  .proxy { margin-bottom: 8px; }
  .addrs { display: flex; gap: 6px; flex-wrap: wrap; justify-content: flex-end; }
  .addr { gap: 8px; }
  .quick { margin-top: 8px; }
  @media (max-width: 900px) {
    .stats { grid-template-columns: 1fr 1fr; }
    .stats .stat:last-child { grid-column: span 2; }
  }
</style>
