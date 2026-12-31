<script lang="ts">
import { Settings } from "@safe/icons/svelte";
import { l, localeState } from "#lib/i18n.svelte";
import type { Component } from "svelte";
import type { Section } from "#lib/monitoring";

type ScreenItem = {
  id: Section;
  name: string;
  icon: Component<{ size?: number }>;
};

let {
  compact,
  sidebarOpen,
  section,
  screens,
  criticalCount,
  criticalLabel,
  userName = "",
  onNavigate,
  onOpenAccount,
  onOpenSettings,
  onCloseMobile,
}: {
  compact: boolean;
  sidebarOpen: boolean;
  section: Section;
  screens: readonly ScreenItem[];
  criticalCount: number;
  criticalLabel: string;
  userName?: string;
  onNavigate: (id: Section) => void;
  onOpenAccount: () => void;
  onOpenSettings: () => void;
  onCloseMobile: () => void;
} = $props();

const initials = $derived(
  (userName.trim().slice(0, 2) || "U").toUpperCase(),
);
const accountLabel = $derived(
  userName.trim() || (localeState.locale === "ar" ? "الحساب" : "Account"),
);
</script>

{#if sidebarOpen}
  <button
    class="fixed inset-0 z-30 bg-overlay/40 lg:hidden"
    aria-label={l("safe_console_close_menu")}
    onclick={onCloseMobile}
  ></button>
{/if}

<aside
  class={[
    "flex h-full w-full flex-col bg-background",
    sidebarOpen
      ? "fixed bottom-7 start-0 top-10 z-40 w-[min(280px,85vw)] border-e border-sidebar-border lg:static lg:z-auto lg:w-full lg:border-e-0"
      : "hidden lg:flex",
  ]}
>
  <div class="flex flex-1 flex-col gap-1 overflow-y-auto px-2.5 py-3">
    <nav aria-label={l("safe_console_main_navigation")} class="flex flex-col gap-0.5">
      {#each screens as screen}
        {#if screen.id === "overview" || screen.id === "alerts" || screen.id === "policies"}
          <p
            class={[
              "px-2.5 pb-1 pt-3 text-[10.5px] font-semibold uppercase tracking-wider text-muted-foreground/80 first:pt-1",
              compact && "lg:hidden",
            ]}
          >
            {screen.id === "overview"
              ? l("safe_console_workspace")
              : screen.id === "alerts"
                ? l("safe_console_defense_soc")
                : l("safe_console_governance")}
          </p>
        {/if}

        <button
          aria-label={screen.name}
          title={screen.name}
          aria-current={section === screen.id ? "page" : undefined}
          onclick={() => onNavigate(screen.id)}
          class={[
            "group relative flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-start text-[13px] font-medium transition-colors",
            compact && "lg:justify-center lg:px-0",
            section === screen.id
              ? "bg-sidebar-accent font-semibold text-sidebar-accent-foreground"
              : "text-muted-foreground hover:bg-muted/70 hover:text-foreground",
          ]}
        >
          {#if section === screen.id}
            <span
              class="absolute inset-y-1.5 start-0 w-0.5 rounded-full bg-brand-accent"
              aria-hidden="true"
            ></span>
          {/if}
          <screen.icon size={18} />
          <span class={["truncate", compact && "lg:hidden"]}>{screen.name}</span>

          {#if screen.id === "incidents" && criticalCount > 0}
            <b
              aria-label={`${criticalCount} ${criticalLabel}`}
              class={[
                "ms-auto rounded bg-brand-tint px-1.5 py-0.5 text-[10.5px] font-semibold text-brand-text",
                compact && "lg:hidden",
              ]}
            >
              {criticalCount}
            </b>
          {/if}
        </button>
      {/each}

      <button
        type="button"
        aria-label={l("safe_console_settings")}
        title={l("safe_console_settings")}
        aria-current={section === "settings" ? "page" : undefined}
        onclick={onOpenSettings}
        class={[
          "group relative flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-start text-[13px] font-medium transition-colors",
          compact && "lg:justify-center lg:px-0",
          section === "settings"
            ? "bg-sidebar-accent font-semibold text-sidebar-accent-foreground"
            : "text-muted-foreground hover:bg-muted/70 hover:text-foreground",
        ]}
      >
        {#if section === "settings"}
          <span
            class="absolute inset-y-1.5 start-0 w-0.5 rounded-full bg-brand-accent"
            aria-hidden="true"
          ></span>
        {/if}
        <Settings size={18} />
        <span class={["truncate", compact && "lg:hidden"]}>{l("safe_console_settings")}</span>
      </button>
    </nav>

    <div class="mt-auto flex flex-col gap-0.5 border-t border-sidebar-border pt-2.5">
      <button
        type="button"
        aria-label={accountLabel}
        title={accountLabel}
        aria-current={section === "account" ? "page" : undefined}
        onclick={onOpenAccount}
        class={[
          "group relative flex w-full items-center gap-2.5 rounded-md px-2.5 py-2 text-start text-[13px] font-medium transition-colors",
          compact && "lg:justify-center lg:px-0",
          section === "account"
            ? "bg-sidebar-accent font-semibold text-sidebar-accent-foreground"
            : "text-muted-foreground hover:bg-muted/70 hover:text-foreground",
        ]}
      >
        {#if section === "account"}
          <span
            class="absolute inset-y-1.5 start-0 w-0.5 rounded-full bg-brand-accent"
            aria-hidden="true"
          ></span>
        {/if}
        <span
          class="flex size-5 shrink-0 items-center justify-center rounded-full bg-brand-tint text-[10px] font-semibold text-brand-text"
        >
          {initials}
        </span>
        <span class={["truncate", compact && "lg:hidden"]}>{accountLabel}</span>
      </button>
    </div>
  </div>
</aside>
