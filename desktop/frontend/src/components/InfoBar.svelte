<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  import type { Snippet } from "svelte";
  import Icon from "./Icon.svelte";
  let {
    kind = "info",
    title = "",
    ondismiss,
    children,
    actions,
  }: {
    kind?: "info" | "warning" | "error" | "success";
    title?: string;
    ondismiss?: () => void;
    children?: Snippet;
    actions?: Snippet;
  } = $props();
  const icon = { info: "info", warning: "warning", error: "error", success: "check" };
</script>

<div class="bar {kind}" role={kind === "error" ? "alert" : "status"}>
  <span class="ic"><Icon name={icon[kind]} size={18} stroke={1.8} /></span>
  <div class="body">
    {#if title}<span class="title-text">{title}</span>{/if}
    {#if children}<span class="msg">{@render children()}</span>{/if}
    {#if actions}<div class="actions">{@render actions()}</div>{/if}
  </div>
  {#if ondismiss}
    <button class="btn subtle icon close" onclick={ondismiss} aria-label="close"><Icon name="close" size={16} /></button>
  {/if}
</div>

<style>
  .bar {
    display: flex; align-items: flex-start; gap: 12px;
    padding: 12px 12px 12px 16px; padding-inline-start: 16px;
    border-radius: var(--radius); border: 1px solid var(--stroke);
    background: var(--info-bg);
  }
  .warning { background: var(--warn-bg); }
  .error { background: var(--err-bg); }
  .success { background: var(--ok-bg); }
  .ic { margin-top: 2px; color: var(--accent); flex: none; }
  .warning .ic { color: var(--warn-icon); }
  .error .ic { color: var(--danger); }
  .success .ic { color: var(--ok); }
  .body { flex: 1; min-width: 0; display: flex; flex-wrap: wrap; align-items: baseline; column-gap: 12px; row-gap: 4px; }
  .title-text { font-weight: 600; }
  .msg { color: var(--text); }
  .actions { display: flex; gap: 8px; width: 100%; margin-top: 6px; }
  .close { margin: -4px; }
</style>
