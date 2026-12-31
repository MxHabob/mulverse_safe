<script lang="ts">
import { LockClosed, Refresh } from "@safe/icons/svelte";
import { toast } from "@safe/ui";
import { onMount } from "svelte";
import {
  checkDesktopAppUpdate,
  installDesktopAppUpdate,
} from "#lib/core/app-release";
import { l } from "#lib/i18n.svelte";

let {
  ar,
  dark,
  connected,
  loading,
  alertsCount,
  incidentsCount,
  lastUpdated,
  panelOpen,
  planLabel = "",
  version = "",
  onTogglePanel,
  onOpenLicensing,
  onOpenChangelog,
}: {
  ar: boolean;
  dark: boolean;
  connected: boolean;
  loading: boolean;
  alertsCount: number;
  incidentsCount: number;
  lastUpdated: Date;
  panelOpen: boolean;
  planLabel?: string;
  version?: string;
  onTogglePanel: (tab?: "problems" | "output" | "terminal" | "ports") => void;
  onOpenLicensing?: () => void;
  onOpenChangelog?: () => void;
} = $props();

let checkingUpdate = $state(false);
let installingUpdate = $state(false);
let availableUpdateVersion = $state<string | null>(null);

onMount(() => {
  void checkDesktopAppUpdate().then((res) => {
    if (res.status === "available" && res.version) {
      availableUpdateVersion = res.version;
    }
  });
});

async function handleCheckUpdates() {
  if (availableUpdateVersion) {
    installingUpdate = true;
    try {
      await installDesktopAppUpdate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
      onOpenChangelog?.();
    } finally {
      installingUpdate = false;
    }
    return;
  }

  checkingUpdate = true;
  try {
    const res = await checkDesktopAppUpdate();
    if (res.status === "available") {
      availableUpdateVersion = res.version || null;
      toast.info(`${l("safe_console_update_available")}: v${res.version}`);
      onOpenChangelog?.();
    } else if (res.status === "up_to_date") {
      toast.success(l("safe_console_up_to_date"));
    } else if (res.status === "not_desktop") {
      toast.info(l("safe_console_updates_desktop_only"));
    } else {
      toast.error(res.message);
    }
  } finally {
    checkingUpdate = false;
  }
}
</script>

<footer
  class="fixed inset-x-0 bottom-0 z-30 flex h-7 select-none items-center justify-between border-t border-border bg-card px-2 text-[11px] text-muted-foreground tabular-nums"
>
  <div class="flex items-center gap-1.5">
    <span class="inline-flex items-center gap-1.5 px-1.5 font-medium text-foreground">
      <span
        class={[
          "size-1.5 rounded-full",
          loading
            ? "animate-pulse bg-warning"
            : connected
              ? "bg-success"
              : "bg-muted-foreground/60",
        ]}
      ></span>
      {loading
        ? l("safe_console_syncing")
        : connected
          ? l("safe_console_live")
          : l("safe_console_local")}
    </span>

    <button
      type="button"
      onclick={() => onTogglePanel("problems")}
      class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 hover:bg-muted hover:text-foreground"
      title={l("safe_console_toggle_problems_panel")}
    >
      <span>{l("safe_console_incidents")}:</span>
      <strong class="font-semibold text-foreground">{incidentsCount}</strong>
      <span class="hidden sm:inline">· {l("safe_nav_alerts")}: {alertsCount}</span>
    </button>

    <button
      type="button"
      onclick={() => onTogglePanel("terminal")}
      class={[
        "inline-flex items-center gap-1 rounded px-1.5 py-0.5 font-mono transition-colors hover:bg-muted hover:text-foreground",
        panelOpen && "bg-muted text-foreground",
      ]}
      title={l("safe_console_toggle_terminal_ctrl")}
    >
      <span>&gt;_</span>
      <span>{l("safe_console_terminal")}</span>
    </button>
  </div>

  <div class="flex items-center gap-2 px-1.5">
    {#if onOpenLicensing}
      <button
        type="button"
        onclick={onOpenLicensing}
        class="inline-flex items-center gap-1 rounded px-1.5 py-0.5 hover:bg-muted hover:text-foreground"
        title={l("safe_settings_nav_licensing")}
      >
        <LockClosed size={11} />
        <span class="hidden sm:inline">{planLabel || l("safe_settings_nav_licensing")}</span>
      </button>
    {/if}

    <button
      type="button"
      disabled={checkingUpdate || installingUpdate}
      onclick={() => void handleCheckUpdates()}
      class={[
        "inline-flex items-center gap-1 rounded px-1.5 py-0.5 hover:bg-muted hover:text-foreground disabled:opacity-50",
        availableUpdateVersion && "text-brand-accent font-medium",
      ]}
      title={l("safe_console_check_updates")}
    >
      <Refresh size={11} class={checkingUpdate || installingUpdate ? "animate-spin" : ""} />
      <span class="hidden md:inline">
        {availableUpdateVersion
          ? `v${availableUpdateVersion}`
          : l("safe_console_check_updates")}
      </span>
    </button>

    <button
      type="button"
      onclick={() => onTogglePanel("ports")}
      class="hidden rounded px-1.5 py-0.5 hover:bg-muted hover:text-foreground sm:inline"
    >
      {l("safe_console_ports")}
    </button>
    <span class="hidden md:inline">
      <bdi>
        {lastUpdated.toLocaleTimeString(ar ? "ar-EG-u-nu-latn" : "en-GB", {
          hour: "2-digit",
          minute: "2-digit",
        })}
      </bdi>
    </span>
    <span>{dark ? l("safe_console_dark") : l("safe_console_light")}</span>
    <span>·</span>
    <span>{l("safe_console_lang_code")}</span>

    {#if version}
      {#if onOpenChangelog}
        <button
          type="button"
          onclick={onOpenChangelog}
          class="hidden rounded px-1.5 py-0.5 font-mono text-[10.5px] hover:bg-muted hover:text-foreground sm:inline"
          title={l("safe_console_changelog")}
        >
          v{version}
        </button>
      {:else}
        <span class="hidden font-mono text-[10.5px] sm:inline">v{version}</span>
      {/if}
    {/if}
  </div>
</footer>
