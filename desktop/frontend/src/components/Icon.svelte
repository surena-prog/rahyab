<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
<script lang="ts">
  // Line icons drawn for Rahyab on a 24-unit grid (1.5 stroke, round caps).
  let { name, size = 20, stroke = 1.6, flip = false }: { name: string; size?: number; stroke?: number; flip?: boolean } = $props();

  const paths: Record<string, string> = {
    home: "M4 10.5 12 4l8 6.5V19a1 1 0 0 1-1 1h-4.5v-5.5h-5V20H5a1 1 0 0 1-1-1z",
    route: "M6 18.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM18 10.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM8.4 15.2C10 13 12 14.6 14 12.4c.9-1 1.3-2 1.6-3",
    settings: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6Z M19.4 13.5a7.6 7.6 0 0 0 0-3l2-1.5-2-3.4-2.3.9a7.6 7.6 0 0 0-2.6-1.5L14 2.6h-4l-.5 2.4A7.6 7.6 0 0 0 6.9 6.5l-2.3-.9-2 3.4 2 1.5a7.6 7.6 0 0 0 0 3l-2 1.5 2 3.4 2.3-.9a7.6 7.6 0 0 0 2.6 1.5l.5 2.4h4l.5-2.4a7.6 7.6 0 0 0 2.6-1.5l2.3.9 2-3.4z",
    logs: "M7 3.5h7.5L19 8v12a.5.5 0 0 1-.5.5h-11A.5.5 0 0 1 7 20V4a.5.5 0 0 1 0-.5ZM14 3.5V8.5h5M10 12.5h6M10 16h6",
    info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM12 11v5.5M12 7.6v.2",
    power: "M12 3.5v8M7.05 6.4a7 7 0 1 0 9.9 0",
    copy: "M9 9h10.5v11.5H9zM15 9V4.5H4.5V15H9",
    check: "M5 12.5 9.5 17 19 7.5",
    close: "M6 6l12 12M18 6 6 18",
    warning: "M12 4 2.8 19.5h18.4zM12 10v4.5M12 17.2v.2",
    error: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM9 9l6 6M15 9l-6 6",
    shield: "M12 3 5 6v5.5c0 4.4 3 8 7 9.5 4-1.5 7-5.1 7-9.5V6zM9 12l2.2 2.2L15.5 10",
    globe: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM3.5 9h17M3.5 15h17M12 3c-2.6 2.6-3.6 5.6-3.6 9s1 6.4 3.6 9c2.6-2.6 3.6-5.6 3.6-9S14.6 5.6 12 3Z",
    monitor: "M3.5 5h17v11h-17zM9 20h6M12 16v4",
    download: "M12 4v11M7.5 10.5 12 15l4.5-4.5M5 19.5h14",
    upload: "M12 15V4M7.5 8.5 12 4l4.5 4.5M5 19.5h14",
    clock: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18ZM12 7.5V12l3 2",
    server: "M4 4.5h16v6H4zM4 13.5h16v6H4zM7.5 7.5h.01M7.5 16.5h.01",
    bolt: "M13 3 5.5 13.5H12L11 21l7.5-10.5H12z",
    split: "M4 6h5l10 12M14 6h5M19 6l-4 4.6M4 18h5",
    language: "M4 5h9M8.5 3v2M11 5c-.6 3.5-3 6.5-6 8M6.5 8c1 2 2.6 3.6 4.5 4.5M13 20l3.5-8 3.5 8M14 17.5h5",
    palette: "M12 3a9 9 0 0 0 0 18c1.1 0 1.6-.8 1.6-1.6 0-.5-.2-.9-.5-1.3-.3-.3-.5-.7-.5-1.2 0-.9.7-1.6 1.6-1.6H16a5 5 0 0 0 5-5C21 6.6 17 3 12 3ZM7.5 12h.01M9.5 7.5h.01M14.5 7.5h.01",
    key: "M14.5 13a4.5 4.5 0 1 0-4.3-3.2L3.5 16.5V20H7v-2h2v-2h2l1.3-1.3a4.5 4.5 0 0 0 2.2.3ZM16 8h.01",
    user: "M12 12a4 4 0 1 0 0-8 4 4 0 0 0 0 8ZM4.5 20.5c.8-3.6 3.8-5.5 7.5-5.5s6.7 1.9 7.5 5.5",
    refresh: "M19.5 12A7.5 7.5 0 1 1 17 6.4M19.5 4v4h-4",
    stethoscope: "M6 3.5v5a4 4 0 0 0 8 0v-5M10 12.5v2a5 5 0 0 0 10 0v-1.5M20 13a1.75 1.75 0 1 0 0-3.5 1.75 1.75 0 0 0 0 3.5Z",
    rocket: "M14.5 4.5c2.5-1 5-1 5-1s0 2.5-1 5L12 15l-3-3zM9 12l-3.5.5L4 15l4 1M12 15l-.5 3.5L9 20l-1-4M15 9h.01",
    play: "M8 5.5v13l10-6.5z",
    stop: "M7 7h10v10H7z",
    trash: "M5 7h14M10 7V4.5h4V7M7 7l1 13h8l1-13",
    folder: "M3.5 6.5a1 1 0 0 1 1-1H10l2 2h7.5a1 1 0 0 1 1 1V18a1 1 0 0 1-1 1h-15a1 1 0 0 1-1-1z",
    external: "M14 4.5h5.5V10M19.5 4.5 11 13M17 14v5.5H4.5V7H10",
    chevron: "M9 6l6 6-6 6",
    lock: "M6.5 10.5h11v9.5h-11zM8.5 10.5V8a3.5 3.5 0 0 1 7 0v2.5",
    network: "M12 9.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM5.5 19.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM18.5 19.5a2.5 2.5 0 1 0 0-5 2.5 2.5 0 0 0 0 5ZM12 9.5V12m0 0-5 3m5-3 5 3",
    terms: "M6 3.5h12v17H6zM9 8h6M9 11.5h6M9 15h3.5",
    heart: "M12 20s-7.5-4.6-7.5-10A4.3 4.3 0 0 1 12 7.4 4.3 4.3 0 0 1 19.5 10c0 5.4-7.5 10-7.5 10Z",
  };
</script>

<svg
  width={size}
  height={size}
  viewBox="0 0 24 24"
  fill="none"
  stroke="currentColor"
  stroke-width={stroke}
  stroke-linecap="round"
  stroke-linejoin="round"
  aria-hidden="true"
  style:transform={flip ? "scaleX(-1)" : undefined}
>
  <path d={paths[name] ?? paths.info} />
</svg>
