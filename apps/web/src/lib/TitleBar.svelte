<script lang="ts">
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
  title,
  connected,
  loading,
  onToggleSidebar,
  onRefresh,
  onToggleTheme,
  onToggleLanguage,
}: {
  ar: boolean;
  dark: boolean;
  title: string;
  connected: boolean;
  loading: boolean;
  onToggleSidebar: () => void;
  onRefresh: () => void;
  onToggleTheme: () => void;
  onToggleLanguage: () => void;
} = $props();

const copy = (arabic: string, english: string) => (ar ? arabic : english);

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
    <Button
      variant="ghost"
      size="icon-sm"
      aria-label={copy("القائمة الجانبية", "Sidebar")}
      onclick={onToggleSidebar}
    >
      <Sidebar size={18} />
    </Button>

    <div class="flex items-center gap-2 text-[13px] font-semibold tracking-tight" dir="ltr">
      <Logo size={18} />
      <span>Mulverse <strong class="text-brand-accent">Safe</strong></span>
    </div>

    <span class="hidden text-muted-foreground/45 sm:inline">/</span>
    <span class="hidden text-[13px] font-medium text-muted-foreground sm:inline">{title}</span>
  </div>

  <div class="flex items-center gap-1.5">
    <Badge variant={connected ? "default" : "secondary"}>
      {connected
        ? copy("متصل", "Connected")
        : copy("غير متصل", "Disconnected")}
    </Badge>

    <Button
      variant="ghost"
      size="icon-sm"
      title={copy("تحديث البيانات", "Refresh")}
      aria-label={copy("تحديث البيانات", "Refresh")}
      disabled={loading || !connected}
      onclick={onRefresh}
    >
      <Refresh size={16} />
    </Button>

    <Button
      variant="ghost"
      size="icon-sm"
      aria-label={copy("تبديل المظهر", "Switch theme")}
      onclick={onToggleTheme}
    >
      {#if dark}<Sun size={16} />{:else}<Moon size={16} />{/if}
    </Button>

    <Button variant="ghost" size="sm" onclick={onToggleLanguage}>
      {ar ? "EN" : "عربي"}
    </Button>

    {#if isDesktop && !isMac}
      <div class="ms-1 flex items-center gap-0.5 border-s border-border ps-2">
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={copy("تصغير", "Minimize")}
          onclick={() => void winCmd("minimize")}
        >
          <Minus size={14} />
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={copy("تكبير", "Maximize")}
          onclick={() => void winCmd("toggleMaximize")}
        >
          {#if isMaximized}<Restore size={14} />{:else}<Maximize size={14} />{/if}
        </Button>
        <Button
          variant="ghost"
          size="icon-sm"
          class="hover:bg-destructive/15 hover:text-destructive"
          aria-label={copy("إغلاق", "Close")}
          onclick={() => void winCmd("close")}
        >
          <XMark size={15} />
        </Button>
      </div>
    {/if}
  </div>
</header>
