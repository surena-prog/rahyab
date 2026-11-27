<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  import { tick } from "svelte";
  import { copyText } from "../lib/api";
  import { app, t, toast } from "../lib/store.svelte";
  import Icon from "../components/Icon.svelte";

  let box: HTMLDivElement | undefined = $state();
  let follow = $state(true);

  $effect(() => {
    void app.logs.length;
    if (follow) void tick().then(() => box && (box.scrollTop = box.scrollHeight));
  });

  function onScroll() {
    if (!box) return;
    follow = box.scrollHeight - box.scrollTop - box.clientHeight < 24;
  }

  async function copyAll() {
    await copyText(app.logs.join("\n"));
    toast(t("copied"));
  }
</script>

<div class="head">
  <h1 class="title">{t("logs_title")}</h1>
  <button class="btn" onclick={copyAll} disabled={!app.logs.length}><Icon name="copy" size={16} />{t("logs_copy")}</button>
</div>
<div class="card log selectable ltr" bind:this={box} onscroll={onScroll}>
  {#if app.logs.length === 0}
    <p class="muted empty">{t("logs_empty")}</p>
  {:else}
    {#each app.logs as line, i (i)}
      <div class="line" class:err={/fail|error|خطا/i.test(line)} class:ok={/\[connected\]|test_ok/.test(line)}>{line}</div>
    {/each}
  {/if}
</div>

<style>
  .head { display: flex; align-items: center; justify-content: space-between; margin-bottom: 16px; }
  .log {
    height: calc(100vh - 160px); overflow: auto; padding: 12px 16px;
    font-family: var(--mono); font-size: 12.5px; line-height: 1.75; text-align: left;
  }
  .line { white-space: pre-wrap; word-break: break-all; color: var(--text-2); }
  .line.err { color: var(--danger); }
  .line.ok { color: var(--ok); }
  .empty { font-family: var(--font); text-align: center; padding: 40px; direction: rtl; }
  :global([dir="ltr"]) .empty { direction: ltr; }
</style>
