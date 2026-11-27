<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  import { onMount } from "svelte";
  import { app, init, t, type Page } from "./lib/store.svelte";
  import Icon from "./components/Icon.svelte";
  import Khatam from "./components/Khatam.svelte";
  import Home from "./pages/Home.svelte";
  import Strategies from "./pages/Strategies.svelte";
  import Settings from "./pages/Settings.svelte";
  import Logs from "./pages/Logs.svelte";
  import About from "./pages/About.svelte";
  import Onboarding from "./pages/Onboarding.svelte";

  const nav: { id: Page; icon: string; key: "nav_home" | "nav_strategies" | "nav_settings" | "nav_logs" | "nav_about" }[] = [
    { id: "home", icon: "home", key: "nav_home" },
    { id: "strategies", icon: "route", key: "nav_strategies" },
    { id: "settings", icon: "settings", key: "nav_settings" },
  ];
  const navFooter: typeof nav = [
    { id: "logs", icon: "logs", key: "nav_logs" },
    { id: "about", icon: "info", key: "nav_about" },
  ];

  // Theme: follow Windows unless the user picked one.
  const mq = window.matchMedia("(prefers-color-scheme: dark)");
  let systemDark = $state(mq.matches);
  mq.addEventListener("change", (e) => (systemDark = e.matches));

  $effect(() => {
    const s = app.settings;
    const dark = s?.theme === "dark" || (s?.theme !== "light" && systemDark);
    app.dark = dark;
    document.documentElement.classList.toggle("dark", dark);
    const l = s?.lang ?? "fa";
    document.documentElement.lang = l;
    document.documentElement.dir = l === "fa" ? "rtl" : "ltr";
    document.title = t("app_name");
  });

  onMount(() => {
    void init();
  });

  const dot = $derived(
    app.state.state === "connected" ? "on" : app.state.state === "stopped" ? "off" : "busy",
  );
</script>

{#if !app.ready}
  <div class="splash"><Khatam size={56} /></div>
{:else if !app.settings?.tosAccepted}
  <Onboarding />
{:else}
  <div class="shell">
    <nav aria-label="main">
      <div class="brand">
        <span class="logo"><Khatam size={26} star="var(--accent)" route={app.dark ? "#202020" : "#ffffff"} /></span>
        <span class="name">{t("app_name")}</span>
        <span class="dot {dot}" title={t(`state_${app.state.state}`)}></span>
      </div>
      <ul>
        {#each nav as n (n.id)}
          <li>
            <button class:sel={app.page === n.id} onclick={() => (app.page = n.id)} aria-current={app.page === n.id ? "page" : undefined}>
              <Icon name={n.icon} size={18} />
              <span>{t(n.key)}</span>
            </button>
          </li>
        {/each}
      </ul>
      <ul class="foot">
        {#each navFooter as n (n.id)}
          <li>
            <button class:sel={app.page === n.id} onclick={() => (app.page = n.id)} aria-current={app.page === n.id ? "page" : undefined}>
              <Icon name={n.icon} size={18} />
              <span>{t(n.key)}</span>
            </button>
          </li>
        {/each}
      </ul>
    </nav>
    <main>
      {#key app.page}
        <div class="page page-enter">
          {#if app.page === "home"}<Home />
          {:else if app.page === "strategies"}<Strategies />
          {:else if app.page === "settings"}<Settings />
          {:else if app.page === "logs"}<Logs />
          {:else}<About />{/if}
        </div>
      {/key}
    </main>
  </div>
{/if}

{#if app.toast}
  <div class="toast" role="status">{app.toast}</div>
{/if}

<style>
  .splash { height: 100%; display: grid; place-items: center; color: var(--accent); opacity: 0.7; }
  .shell { display: grid; grid-template-columns: var(--nav-w) 1fr; height: 100%; }
  nav { display: flex; flex-direction: column; padding: 12px 6px 8px; min-height: 0; }
  .brand { display: flex; align-items: center; gap: 10px; padding: 6px 12px 18px; }
  .logo { display: grid; place-items: center; }
  .name { font-size: 18px; font-weight: 700; letter-spacing: -0.2px; }
  .dot { width: 8px; height: 8px; border-radius: 50%; margin-inline-start: auto; background: var(--text-3); }
  .dot.on { background: var(--ok); box-shadow: 0 0 0 3px color-mix(in srgb, var(--ok) 22%, transparent); }
  .dot.busy { background: var(--saffron); animation: pulse 1.2s ease-in-out infinite; }
  @keyframes pulse { 50% { opacity: 0.35; } }
  ul { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 3px; }
  ul.foot { margin-top: auto; }
  li button {
    position: relative; width: 100%; display: flex; align-items: center; gap: 14px;
    padding: 0 14px; height: 38px; border: none; border-radius: 5px; background: transparent;
    color: var(--text); cursor: default; text-align: start;
  }
  li button:hover { background: var(--subtle-hover); }
  li button:active { background: var(--subtle-press); color: var(--text-2); }
  li button.sel { background: var(--subtle-hover); font-weight: 600; }
  li button.sel::before {
    content: ""; position: absolute; inset-inline-start: 0; top: 50%; width: 3px; height: 16px;
    margin-top: -8px; border-radius: 2px; background: var(--accent);
  }
  main {
    background: var(--layer);
    border-start-start-radius: 8px;
    border-top: 1px solid var(--layer-stroke);
    border-inline-start: 1px solid var(--layer-stroke);
    overflow-y: auto; min-height: 0;
  }
  .page { max-width: 920px; margin: 0 auto; padding: 28px 36px 40px; }
  .toast {
    position: fixed; bottom: 24px; left: 50%; transform: translateX(-50%);
    background: var(--solid); color: var(--text); border: 1px solid var(--stroke-2);
    box-shadow: var(--shadow-lg); padding: 10px 18px; border-radius: var(--radius);
    animation: fade-in 0.2s; max-width: 70%; z-index: 10;
  }
</style>
