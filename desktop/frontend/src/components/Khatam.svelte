<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  // The Rahyab mark: an eight-pointed star (khatam) with the route across it.
  let {
    size = 48,
    star = "currentColor",
    route = "var(--accent)",
    end = "#F6BE48",
  }: { size?: number; star?: string; route?: string; end?: string } = $props();
</script>

<svg width={size} height={size} viewBox="18 18 72 72" aria-hidden="true">
  <path fill={star} d="M35,35 L73,35 L73,73 L35,73 Z M54,27.1 L80.9,54 L54,80.9 L27.1,54 Z" />
  <path fill="none" stroke={route} stroke-width="4.2" stroke-linecap="round" d="M43,64 C43,52 65,57 65,44" />
  <circle cx="43" cy="64" r="4" fill={route} />
  <circle cx="65" cy="44" r="4.6" fill={end} />
</svg>
