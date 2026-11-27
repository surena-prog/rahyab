<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  import { openURL } from "../lib/api";
  import { app, t, saveSettings } from "../lib/store.svelte";
  import Icon from "../components/Icon.svelte";
  import Khatam from "../components/Khatam.svelte";
  import Segmented from "../components/Segmented.svelte";

  const TOS = "https://www.cloudflare.com/application/terms/";
</script>

<div class="wrap">
  <div class="lang">
    <Segmented value={app.settings?.lang ?? "fa"} onchange={(v) => saveSettings({ lang: v })}
      options={[{ value: "fa", label: "فارسی" }, { value: "en", label: "English" }]} />
  </div>
  <div class="panel card">
    <span class="mark"><Khatam size={58} star="var(--on-accent)" route="var(--accent)" /></span>
    <h1 class="title">{t("onb_title")}</h1>
    <p class="muted body">{t("onb_body")}</p>
    <ul class="points">
      <li><Icon name="globe" size={18} />{t("onb_point1")}</li>
      <li><Icon name="monitor" size={18} />{t("onb_point2")}</li>
      <li><Icon name="split" size={18} />{t("onb_point3")}</li>
    </ul>
    <div class="tos">
      <Icon name="terms" size={18} />
      <div>
        <p>{t("onb_tos")}</p>
        <a href={TOS} onclick={(e) => { e.preventDefault(); openURL(TOS); }}>{t("onb_tos_link")}</a>
      </div>
    </div>
    <button class="btn accent go" onclick={() => saveSettings({ tosAccepted: true })}>{t("onb_accept")}</button>
  </div>
</div>

<style>
  .wrap { height: 100%; display: grid; place-items: center; padding: 24px; position: relative; overflow-y: auto; }
  .lang { position: absolute; top: 16px; inset-inline-end: 20px; }
  .panel { max-width: 560px; width: 100%; padding: 36px 40px 32px; display: flex; flex-direction: column; align-items: center; text-align: center; box-shadow: var(--shadow-lg); }
  .mark {
    width: 88px; height: 88px; border-radius: 20px; display: grid; place-items: center; margin-bottom: 18px;
    background: radial-gradient(circle at 30% 25%, color-mix(in srgb, var(--accent) 80%, white), var(--accent) 65%);
    box-shadow: 0 8px 24px color-mix(in srgb, var(--accent) 35%, transparent);
  }
  .body { margin-top: 8px; }
  .points { list-style: none; padding: 0; margin: 20px 0 0; display: flex; flex-direction: column; gap: 8px; align-self: stretch; }
  .points li { display: flex; align-items: center; gap: 12px; padding: 10px 14px; border-radius: var(--radius); background: var(--card-2); border: 1px solid var(--stroke); text-align: start; }
  .points :global(svg) { color: var(--accent); flex: none; }
  .tos { display: flex; gap: 12px; margin-top: 20px; text-align: start; align-self: stretch; color: var(--text-2); font-size: 13px; }
  .tos :global(svg) { flex: none; margin-top: 3px; }
  .go { margin-top: 24px; min-width: 220px; min-height: 40px; font-weight: 600; }
</style>
