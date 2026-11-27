<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  import { openURL } from "../lib/api";
  import { app, t } from "../lib/store.svelte";
  import Icon from "../components/Icon.svelte";
  import Khatam from "../components/Khatam.svelte";

  const SOURCE = $derived(app.info?.sourceUrl || "https://github.com/rahyab/rahyab-core");
</script>

<section class="hero">
  <span class="mark"><Khatam size={64} star="var(--on-accent)" route="var(--accent)" /></span>
  <div>
    <h1 class="title">{t("about_title")}</h1>
    <p class="muted">{t("tagline")}</p>
    <p class="caption ver">{t("about_version", { v: app.info?.version ?? "", c: app.info?.coreVersion ?? "" })}</p>
  </div>
</section>

<div class="card">
  <p>{t("about_body")}</p>
  <p class="caption gap">{t("not_affiliated")}</p>
</div>

<h2 class="section-title">GNU GPL v3+</h2>
<div class="card gpl">
  <p>{t("about_gpl")}</p>
  <p class="caption gap">{t("about_copyright")}</p>
  <div class="links">
    <button class="btn" onclick={() => openURL(SOURCE)}><Icon name="external" size={16} />{t("about_source")}</button>
    <button class="btn subtle" onclick={() => openURL("https://www.gnu.org/licenses/gpl-3.0.html")}>GPL-3.0</button>
    <button class="btn subtle" onclick={() => openURL(SOURCE + "/blob/main/THIRD_PARTY_LICENSES.txt")}>{t("about_licenses")}</button>
  </div>
</div>

<h2 class="section-title"><Icon name="heart" size={14} /> </h2>
<div class="card">
  <p class="muted">{t("about_credits")}</p>
</div>

<style>
  .hero { display: flex; align-items: center; gap: 20px; margin-bottom: 20px; }
  .mark {
    width: 96px; height: 96px; border-radius: 22px; display: grid; place-items: center; flex: none;
    background: radial-gradient(circle at 30% 25%, color-mix(in srgb, var(--accent) 80%, white), var(--accent) 65%);
    box-shadow: 0 8px 24px color-mix(in srgb, var(--accent) 35%, transparent);
  }
  .ver { margin-top: 4px; }
  .gap { margin-top: 8px; }
  .links { display: flex; gap: 8px; margin-top: 14px; flex-wrap: wrap; }
  .section-title :global(svg) { vertical-align: -2px; color: var(--danger); }
</style>
