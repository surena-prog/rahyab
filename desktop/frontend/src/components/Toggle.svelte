<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  import { t } from "../lib/store.svelte";
  let {
    checked = false,
    disabled = false,
    onchange,
    label = "",
    showState = true,
  }: { checked?: boolean; disabled?: boolean; onchange?: (v: boolean) => void; label?: string; showState?: boolean } = $props();
</script>

<label class="toggle" class:disabled>
  {#if showState}<span class="state">{checked ? t("yes") : t("no")}</span>{/if}
  <input
    type="checkbox"
    role="switch"
    aria-label={label}
    {checked}
    {disabled}
    onchange={(e) => onchange?.((e.currentTarget as HTMLInputElement).checked)}
  />
  <span class="track"><span class="thumb"></span></span>
</label>

<style>
  .toggle { display: inline-flex; align-items: center; gap: 12px; cursor: default; }
  .toggle.disabled { opacity: 0.5; }
  .state { color: var(--text); min-width: 28px; text-align: end; }
  input { position: absolute; opacity: 0; width: 0; height: 0; }
  .track {
    width: 40px; height: 20px; border-radius: 10px;
    border: 1px solid var(--text-2);
    background: var(--control);
    position: relative; transition: background 0.1s, border-color 0.1s;
    flex: none;
  }
  .thumb {
    position: absolute; top: 50%; inset-inline-start: 4px;
    width: 12px; height: 12px; margin-top: -6px; border-radius: 50%;
    background: var(--text-2);
    transition: inset-inline-start 0.15s cubic-bezier(0.2, 0, 0, 1), width 0.1s, background 0.1s;
  }
  .toggle:hover .thumb { width: 14px; height: 14px; margin-top: -7px; }
  input:checked + .track { background: var(--accent); border-color: var(--accent); }
  input:checked + .track .thumb { background: var(--on-accent); inset-inline-start: 23px; }
  .toggle:hover input:checked + .track .thumb { inset-inline-start: 21px; }
  input:focus-visible + .track { outline: 2px solid var(--text); outline-offset: 2px; }
</style>
