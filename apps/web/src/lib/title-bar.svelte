<script lang="ts">
import { l } from "#lib/i18n.svelte";
import { onMount } from "svelte";
import {
  Logo,
  Maximize,
  Minus,
  Moon,
  Refresh,
  Restore,
  Sidebar,
  Sun,
  XMark,
} from "@safe/icons/svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";

let {
  ar,
  dark,
  teamMode = "red",
  title,
  connected,
  loading,
  showSidebarToggle = true,
  onToggleSidebar,
  onRefresh,
  onToggleTheme,
  onChangeTeamMode,
  onToggleLanguage,
  onOpenActivation,
}: {
  ar: boolean;
  dark: boolean;
  teamMode?: "red" | "blue";
  title: string;
  connected: boolean;
  loading: boolean;
  showSidebarToggle?: boolean;
  onToggleSidebar?: () => void;
  onRefresh?: () => void;
  onToggleTheme: () => void;
  onChangeTeamMode?: (mode: "red" | "blue") => void;
  onToggleLanguage: () => void;
  onOpenActivation?: () => void;
} = $props();

type TauriGlobal = {
  __TAURI_INTERNALS__?: {
    invoke: <T>(cmd: string, args?: Record<string, unknown>) => Promise<T>;
  };
};

let isDesktop = $state(false);
let isMaximized = $state(false);
let isMac = $state(false);

onMount(() => {
  isMac = navigator.userAgent.toLowerCase().includes("mac");
  isDesktop = Boolean(
    (globalThis as unknown as TauriGlobal).__TAURI_INTERNALS__,
  );
});

async function winCmd(cmd: string) {
  const tauri = (globalThis as unknown as TauriGlobal).__TAURI_INTERNALS__;
  if (!tauri?.invoke) return;
  try {
    if (cmd === "toggleMaximize") {
      await tauri.invoke("plugin:window|toggle_maximize", { label: "main" });
      isMaximized = await tauri.invoke<boolean>("plugin:window|is_maximized", {
        label: "main",
      });
    } else if (cmd === "minimize") {
      await tauri.invoke("plugin:window|minimize", { label: "main" });
    } else if (cmd === "close") {
      await tauri.invoke("plugin:window|close", { label: "main" });
    } else if (cmd === "drag") {
      await tauri.invoke("plugin:window|start_dragging", { label: "main" });
    }
  } catch {
    // Running outside Tauri window context
  }
}
</script>

<header
  class="fixed inset-x-0 top-0 z-30 flex h-10 select-none items-center justify-between gap-3 border-b border-border bg-card px-3"
  data-tauri-drag-region
>
  <div class="flex items-center gap-2">
    {#if showSidebarToggle && onToggleSidebar}
      <Button
        variant="ghost"
        size="icon-sm"
        aria-label={l("safe_console_sidebar")}
        onclick={onToggleSidebar}
      >
        <Sidebar size={18} />
      </Button>
    {/if}

    <div class="flex items-center gap-2 text-[13px] font-semibold tracking-tight" dir="ltr">
      <Logo size={18} />
      <span>Mulverse <strong class="text-brand-accent">Safe</strong></span>
    </div>

    <span class="hidden text-muted-foreground/45 sm:inline">/</span>
    <span class="hidden text-[13px] font-medium text-muted-foreground sm:inline">{title}</span>
  </div>

  <div class="flex items-center gap-1.5">
    {#if onChangeTeamMode}
      <div
        role="group"
        aria-label={ar ? "وضع الفريق" : "Team mode"}
        class="flex h-7 items-center gap-0.5 rounded-md border border-border bg-muted/40 p-0.5"
      >
        <button
          type="button"
          onclick={() => onChangeTeamMode("blue")}
          class={[
            "inline-flex h-full items-center gap-1.5 rounded px-2 text-[11px] font-medium transition-all",
            teamMode === "blue"
              ? "bg-card text-foreground shadow-xs"
              : "text-muted-foreground hover:text-foreground",
          ]}
        >
          <span class="size-1.5 rounded-full bg-blue-500"></span>
          <span>{ar ? "الأزرق" : "Blue"}</span>
        </button>
        <button
          type="button"
          onclick={() => onChangeTeamMode("red")}
          class={[
            "inline-flex h-full items-center gap-1.5 rounded px-2 text-[11px] font-medium transition-all",
            teamMode === "red"
              ? "bg-card text-foreground shadow-xs"
              : "text-muted-foreground hover:text-foreground",
          ]}
        >
          <span class="size-1.5 rounded-full bg-red-500"></span>
          <span>{ar ? "الأحمر" : "Red"}</span>
        </button>
      </div>
    {/if}

    <button
      type="button"
      onclick={() => onOpenActivation?.()}
      class="cursor-pointer rounded-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
    >
      <Badge variant={connected ? "default" : "secondary"}>
        {connected
          ? l("safe_console_connected")
          : l("safe_console_disconnected")}
      </Badge>
    </button>

    {#if onRefresh}
      <Button
        variant="ghost"
        size="icon-sm"
        title={l("safe_console_refresh")}
        aria-label={l("safe_console_refresh")}
        disabled={loading || !connected}
        onclick={onRefresh}
      >
        <Refresh size={16} />
      </Button>
    {/if}

    <Button
      variant="ghost"
      size="icon-sm"
      aria-label={l("safe_console_switch_theme")}
      onclick={onToggleTheme}
    >
      {#if dark}<Sun size={16} />{:else}<Moon size={16} />{/if}
    </Button>

    <Button variant="ghost" size="sm" onclick={onToggleLanguage}>
      {l("safe_console_switch_lang_label")}
    </Button>

    {#if isDesktop && !isMac}
      <div class="ms-1 flex items-center gap-0.5 border-s border-border ps-2">
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={l("safe_console_minimize")}
          onclick={() => void winCmd("minimize")}
        >
          <Minus size={14} />
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={l("safe_console_maximize")}
          onclick={() => void winCmd("toggleMaximize")}
        >
          {#if isMaximized}<Restore size={14} />{:else}<Maximize size={14} />{/if}
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          class="hover:bg-destructive/15 hover:text-destructive"
          aria-label={l("safe_console_close")}
          onclick={() => void winCmd("close")}
        >
          <XMark size={15} />
        </Button>
      </div>
    {/if}
  </div>
</header>
