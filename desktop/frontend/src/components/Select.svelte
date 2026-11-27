<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts" generics="T extends string">
  import Icon from "./Icon.svelte";
  let {
    value,
    options,
    onchange,
    label = "",
    width = "200px",
  }: { value: T; options: { value: T; label: string }[]; onchange: (v: T) => void; label?: string; width?: string } =
    $props();
</script>

<span class="wrap" style:width>
  <select class="select" aria-label={label} {value} onchange={(e) => onchange((e.currentTarget as HTMLSelectElement).value as T)}>
    {#each options as o (o.value)}
      <option value={o.value}>{o.label}</option>
    {/each}
  </select>
  <span class="chev"><Icon name="chevron" size={14} /></span>
</span>

<style>
  .wrap { position: relative; display: inline-block; }
  select { width: 100%; }
  select option { background: var(--solid); color: var(--text); }
  .chev { position: absolute; inset-inline-end: 10px; top: 50%; transform: translateY(-50%) rotate(90deg); pointer-events: none; color: var(--text-2); display: grid; }
</style>
