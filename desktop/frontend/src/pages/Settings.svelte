<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  import { onMount } from "svelte";
  import { api, copyText, type DiagReport } from "../lib/api";
  import { app, t, num, saveSettings, refreshInfo, toast, errorMessage } from "../lib/store.svelte";
  import Icon from "../components/Icon.svelte";
  import Toggle from "../components/Toggle.svelte";
  import Select from "../components/Select.svelte";
  import Segmented from "../components/Segmented.svelte";

  const s = $derived(app.settings!);
  let rules = $state(app.settings?.customRules ?? "");
  let port = $state(String(app.settings?.socksPort ?? 10808));
  let license = $state("");
  let account = $state<Record<string, any>>({});
  let busy = $state<Record<string, boolean>>({});
  let diag = $state<DiagReport | null>(null);

  onMount(async () => {
    void refreshInfo();
    try { account = (await api.account()) ?? {}; } catch { account = {}; }
  });

  async function run(key: string, fn: () => Promise<void>) {
    busy[key] = true;
    try { await fn(); } catch (e) { toast(errorMessage(e)); } finally { busy[key] = false; }
  }

  const device = $derived(account.masque?.device_id ?? account.wireguard?.device_id ?? "");

  const saveRules = () => run("rules", async () => { await saveSettings({ split: "custom", customRules: rules }); toast(t("saved")); });
  const savePort = () => {
    const p = parseInt(port.replace(/[۰-۹]/g, (d) => String("۰۱۲۳۴۵۶۷۸۹".indexOf(d))), 10);
    if (p >= 1024 && p <= 65535) void saveSettings({ socksPort: p });
    else port = String(s.socksPort);
  };
  const applyLicense = () => run("license", async () => { await api.setLicense(license); license = ""; toast(t("license_ok")); account = await api.account(); });
  const reset = () => run("reset", async () => { if (!confirm(t("confirm_reset"))) return; await api.resetAccount(); account = await api.account(); });
  const update = () => run("update", async () => { const r = await api.updateCatalog(); toast(r || t("saved")); await refreshInfo(); });
  const install = () => run("helper", async () => { await api.installHelper(); await refreshInfo(); toast(t("helper_installed")); });
  const uninstall = () => run("helper", async () => { await api.uninstallHelper(); await refreshInfo(); });
  const runDiag = () => run("diag", async () => { diag = null; diag = await api.diagnose(); });
  const copyDiag = async () => { await copyText(JSON.stringify(diag, null, 2)); toast(t("copied")); };
</script>

<h1 class="title head">{t("settings_title")}</h1>

<!-- Connection -->
<h2 class="section-title">{t("settings_connection")}</h2>
<div class="group">
  <div class="row">
    <span class="icon-wrap"><Icon name="bolt" /></span>
    <div class="text">
      <div>{t("settings_protocol")}</div>
      <div class="caption">{t(`proto_${s.protocol}` as any)} — {t(`proto_${s.protocol}_desc` as any)}</div>
    </div>
    <Select label={t("settings_protocol")} value={s.protocol} onchange={(v) => saveSettings({ protocol: v })}
      options={[{ value: "auto", label: t("proto_auto") }, { value: "h3", label: t("proto_h3") }, { value: "h2", label: t("proto_h2") }, { value: "wg", label: t("proto_wg") }]} />
  </div>
  <div class="row">
    <span class="icon-wrap"><Icon name="split" /></span>
    <div class="text">
      <div>{t("settings_split")}</div>
      <div class="caption">{t(`split_${s.split}_desc` as any)}</div>
    </div>
    <Select label={t("settings_split")} value={s.split} onchange={(v) => saveSettings({ split: v })}
      options={[{ value: "none", label: t("split_none") }, { value: "ir", label: t("split_ir") }, { value: "custom", label: t("split_custom") }]} />
  </div>
  {#if s.split === "custom"}
    <div class="row sub column">
      <textarea class="textarea mono ltr" spellcheck="false" bind:value={rules} placeholder={"direct suffix:ir\ndirect geoip:ir\nproxy keyword:google\ndefault proxy"}></textarea>
      <div class="rules-foot">
        <span class="caption">{t("split_rules_help")}</span>
        <button class="btn accent" onclick={saveRules} disabled={busy.rules}>{t("save")}</button>
      </div>
    </div>
  {/if}
  <div class="row">
    <span class="icon-wrap"><Icon name="globe" /></span>
    <div class="text">
      <div>{t("system_proxy")}</div>
      <div class="caption">{t("system_proxy_desc")}</div>
    </div>
    <Toggle label={t("system_proxy")} checked={s.systemProxy} disabled={!app.info?.proxySupported} onchange={(v) => saveSettings({ systemProxy: v })} />
  </div>
  <div class="row">
    <span class="icon-wrap"><Icon name="network" /></span>
    <div class="text">
      <div>{t("socks_port")}</div>
      <div class="caption">{t("local_proxy_desc")}</div>
    </div>
    <input class="input ltr port" inputmode="numeric" bind:value={port} onblur={savePort} onkeydown={(e) => e.key === "Enter" && savePort()} />
  </div>
  <div class="row">
    <span class="icon-wrap"><Icon name="lock" /></span>
    <div class="text">
      <div>{t("ipv6")}</div>
      <div class="caption">{t("ipv6_desc")}</div>
    </div>
    <Toggle label={t("ipv6")} checked={s.ipv6} onchange={(v) => saveSettings({ ipv6: v })} />
  </div>
  <div class="row">
    <span class="icon-wrap"><Icon name="shield" /></span>
    <div class="text">
      <div>{t("tun_helper")}</div>
      <div class="caption">{app.info?.tunSupported ? (app.info?.helperInstalled ? t("tun_helper_on") : t("helper_body")) : (app.info?.os === "darwin" ? t("tun_soon") : t("helper_missing"))}</div>
    </div>
    {#if app.info?.tunSupported}
      {#if app.info?.helperInstalled}
        <span class="badge ok"><Icon name="check" size={12} stroke={2.2} />{t("tun_helper_on")}</span>
        <button class="btn" onclick={uninstall} disabled={busy.helper}>{t("uninstall")}</button>
      {:else}
        <button class="btn accent" onclick={install} disabled={busy.helper}><Icon name="shield" size={16} />{t("install")}</button>
      {/if}
    {/if}
  </div>
</div>

<!-- Startup -->
<h2 class="section-title">{t("settings_startup")}</h2>
<div class="group">
  <div class="row">
    <span class="icon-wrap"><Icon name="rocket" /></span>
    <div class="text"><div>{t("autostart")}</div><div class="caption">{t("autostart_desc")}</div></div>
    <Toggle label={t("autostart")} checked={s.autostart} onchange={(v) => saveSettings({ autostart: v })} />
  </div>
  <div class="row">
    <span class="icon-wrap"><Icon name="power" /></span>
    <div class="text"><div>{t("connect_on_start")}</div></div>
    <Toggle label={t("connect_on_start")} checked={s.connectOnStart} onchange={(v) => saveSettings({ connectOnStart: v })} />
  </div>
</div>

<!-- Appearance -->
<h2 class="section-title">{t("settings_appearance")}</h2>
<div class="group">
  <div class="row">
    <span class="icon-wrap"><Icon name="palette" /></span>
    <div class="text"><div>{t("theme")}</div></div>
    <Segmented value={s.theme} onchange={(v) => saveSettings({ theme: v })}
      options={[{ value: "system", label: t("theme_system") }, { value: "light", label: t("theme_light") }, { value: "dark", label: t("theme_dark") }]} />
  </div>
  <div class="row">
    <span class="icon-wrap"><Icon name="language" /></span>
    <div class="text"><div>{t("language")}</div></div>
    <Segmented value={s.lang} onchange={(v) => saveSettings({ lang: v })}
      options={[{ value: "fa", label: "فارسی" }, { value: "en", label: "English" }]} />
  </div>
</div>

<!-- Account -->
<h2 class="section-title">{t("settings_account")}</h2>
<div class="group">
  <div class="row">
    <span class="icon-wrap"><Icon name="user" /></span>
    <div class="text">
      <div>{t("device_id")}</div>
      <div class="caption ltr mono selectable left">{device || t("not_registered")}</div>
    </div>
    {#if account.masque?.enrolled}<span class="badge accent ltr">WARP+</span>{/if}
    <button class="btn danger" onclick={reset} disabled={busy.reset || app.state.state !== "stopped"}>{t("reset_account")}</button>
  </div>
  <div class="row">
    <span class="icon-wrap"><Icon name="key" /></span>
    <div class="text"><div>{t("license")}</div><div class="caption">{t("license_desc")}</div></div>
    <input class="input ltr mono lic" bind:value={license} placeholder="xxxxxxxx-xxxxxxxx-xxxxxxxx" spellcheck="false" />
    <button class="btn" onclick={applyLicense} disabled={busy.license || license.trim().length < 26}>{t("apply")}</button>
  </div>
</div>

<!-- Tools -->
<h2 class="section-title">{t("settings_tools")}</h2>
<div class="group">
  <div class="row">
    <span class="icon-wrap"><Icon name="refresh" /></span>
    <div class="text">
      <div>{t("update_catalog")}</div>
      <div class="caption">{t("catalog_version", { v: app.info?.catalogVersion ? num(app.info.catalogVersion) : t("catalog_builtin") })}</div>
    </div>
    <button class="btn" onclick={update} disabled={busy.update}>
      {#if busy.update}<span class="progress-ring"></span>{/if}{t("update_check")}
    </button>
  </div>
  <div class="row">
    <span class="icon-wrap"><Icon name="stethoscope" /></span>
    <div class="text"><div>{t("diag")}</div><div class="caption">{busy.diag ? t("diag_running") : t("diag_desc")}</div></div>
    {#if diag}<button class="btn subtle" onclick={copyDiag}><Icon name="copy" size={16} />{t("diag_copy")}</button>{/if}
    <button class="btn" onclick={runDiag} disabled={busy.diag}>
      {#if busy.diag}<span class="progress-ring"></span>{/if}{t("diag_run")}
    </button>
  </div>
  {#if diag}
    <div class="row sub column diag">
      <p class="caption">{t("diag_intro")}</p>
      <div class="checks">
        {#each diag.checks ?? [] as c (c.name + c.target)}
          <div class="check">
            <span class="badge {c.ok ? 'ok' : 'fail'}">{c.ok ? t("diag_ok") : t("diag_fail")}</span>
            <span class="ltr mono cname">{c.name}</span>
            <span class="ltr caption ctarget">{c.target}</span>
            <span class="ltr caption cverdict">{c.ok ? (c.ms ? `${c.ms} ms` : "") : c.verdict || c.detail || ""}</span>
          </div>
        {/each}
      </div>
      {#if diag.summary?.length}
        <div class="summary">
          <div class="body-strong">{t("diag_summary")}</div>
          <ul class="ltr selectable">{#each diag.summary as line}<li>{line}</li>{/each}</ul>
        </div>
      {/if}
    </div>
  {/if}
  <div class="row">
    <span class="icon-wrap"><Icon name="folder" /></span>
    <div class="text"><div>{t("data_folder")}</div><div class="caption ltr mono selectable left">{app.info?.dataDir}</div></div>
  </div>
</div>

<style>
  .head { margin-bottom: 18px; }
  .column { flex-direction: column; align-items: stretch; gap: 10px; }
  .rules-foot { display: flex; gap: 16px; align-items: center; justify-content: space-between; }
  .port { width: 110px; text-align: center; }
  .lic { width: 260px; }
  .left { text-align: start; }
  :global([dir="rtl"]) .left { text-align: end; }
  .checks { display: flex; flex-direction: column; gap: 6px; }
  .check { display: grid; grid-template-columns: 72px 130px 1fr auto; align-items: center; gap: 12px; }
  .check .badge { justify-content: center; }
  .cname { font-size: 12.5px; }
  .ctarget { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
  .summary ul { margin: 4px 0 0; padding-inline-start: 20px; color: var(--text-2); }
  .diag { padding-inline-start: 56px; }
</style>
