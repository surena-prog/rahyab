<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts" generics="T extends string">
  import Icon from "./Icon.svelte";
  let {
    value,
    options,
    onchange,
    big = false,
  }: {
    value: T;
    options: { value: T; label: string; desc?: string; icon?: string }[];
    onchange: (v: T) => void;
    big?: boolean;
  } = $props();
</script>

<div class="seg" class:big role="radiogroup">
  {#each options as o (o.value)}
    <button
      type="button"
      role="radio"
      aria-checked={value === o.value}
      class:on={value === o.value}
      onclick={() => onchange(o.value)}
    >
      {#if o.icon}<Icon name={o.icon} size={big ? 20 : 16} />{/if}
      <span class="lbl">
        <span class="name">{o.label}</span>
        {#if big && o.desc}<span class="desc">{o.desc}</span>{/if}
      </span>
    </button>
  {/each}
</div>

<style>
  .seg {
    display: inline-flex; padding: 3px; gap: 2px;
    border-radius: 6px; background: var(--subtle-hover);
    border: 1px solid var(--stroke);
  }
  button {
    display: flex; align-items: center; gap: 8px;
    border: 1px solid transparent; background: transparent;
    padding: 4px 14px; border-radius: 4px; color: var(--text-2);
    cursor: default; transition: background 0.1s, color 0.1s;
  }
  button:hover { color: var(--text); }
  button.on {
    background: var(--card-hover); color: var(--text);
    border-color: var(--stroke); box-shadow: var(--shadow);
  }
  button.on :global(svg) { color: var(--accent); }
  .lbl { display: flex; flex-direction: column; align-items: flex-start; text-align: start; }
  .big { display: grid; grid-auto-flow: column; grid-auto-columns: 1fr; width: 100%; }
  .big button { padding: 10px 14px; gap: 12px; }
  .name { font-weight: 500; }
  .big .name { font-weight: 600; }
  .desc { font-size: 12px; color: var(--text-2); line-height: 1.45; }
</style>
