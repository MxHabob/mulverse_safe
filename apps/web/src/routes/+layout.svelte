<script lang="ts">
import { onMount } from "svelte";
import { goto } from "$app/navigation";
import { page } from "$app/state";
import { QueryClientProvider } from "@tanstack/svelte-query";
import { Toaster, toastStore } from "@safe/ui";
import ActivationDialog from "#lib/activation-dialog.svelte";
import { createAppContext } from "#lib/core/app-context.svelte";
import { playToastSound, sendSystemNotification } from "#lib/core/feedback";
import { queryClient } from "#lib/core/query-client";
import { changeAppLocale, l, localeState } from "#lib/i18n.svelte";
import { getSectionFromPath } from "#lib/monitoring";
import { getTextDirection } from "#lib/paraglide/runtime";
import AnimatedLogo from "#lib/shared/animated-logo.svelte";
import TitleBar from "#lib/title-bar.svelte";
import "./layout.css";

let { children } = $props();

const app = createAppContext();
let ar = $derived(localeState.locale === "ar");
let activationOpen = $state(false);

const inAuthRoute = $derived(
  page.url.pathname === "/onboarding" || page.url.pathname === "/login",
);

const pageTitle = $derived.by(() => {
  const path = page.url.pathname;
  if (path === "/onboarding") return l("safe_onboarding_title");
  if (path === "/login") return l("safe_auth_signin_title");
  switch (getSectionFromPath(path)) {
    case "incidents":
      return l("safe_console_security_incidents");
    case "devices":
      return l("safe_console_devices");
    case "alerts":
      return l("safe_console_network_alerts");
    case "sessions":
      return l("safe_console_pcap_analysis");
    case "policies":
      return l("safe_console_policies_sandbox");
    case "compliance":
      return l("safe_console_compliance_publishers");
    case "settings":
      return l("safe_console_settings");
    default:
      return l("safe_console_overview");
  }
});

const targetRoute = $derived.by(() => {
  if (!app.onboarded) return "/onboarding";
  if (!app.accessKey) return "/login";
  return null;
});

const routeReady = $derived.by(() => {
  if (app.booting) return false;
  const path = page.url.pathname;
  if (targetRoute === "/onboarding") {
    return path === "/onboarding" || path === "/login";
  }
  if (targetRoute === "/login") {
    return path === "/login" || path === "/onboarding";
  }
  return path !== "/onboarding" && path !== "/login";
});

$effect.pre(() => {
  localeState.revision;
  const locale = localeState.locale;
  const dir = getTextDirection(locale);
  if (typeof document !== "undefined") {
    document.documentElement.dir = dir;
    document.documentElement.lang = locale;
  }
});

$effect.pre(() => {
  if (typeof document !== "undefined") {
    document.documentElement.classList.toggle("dark", app.dark);
    document.documentElement.classList.toggle(
      "blue-team",
      app.teamMode === "blue",
    );
    document.documentElement.dataset.team = app.teamMode;
    document.documentElement.style.colorScheme = app.dark ? "dark" : "light";
  }
});

$effect(() => {
  if (app.booting) return;
  const path = page.url.pathname;
  if (!app.onboarded) {
    if (path !== "/onboarding" && path !== "/login") {
      void goto("/onboarding", { replaceState: true });
    }
    return;
  }
  if (!app.accessKey) {
    if (path !== "/login" && path !== "/onboarding") {
      void goto("/login", { replaceState: true });
    }
    return;
  }
  if (path === "/onboarding" || path === "/login") {
    void goto("/", { replaceState: true });
  }
});

onMount(() => {
  const media = window.matchMedia("(prefers-color-scheme: dark)");
  const syncTheme = () => app.setSystemDark(media.matches);
  syncTheme();
  media.addEventListener("change", syncTheme);

  void app.initialize();
  toastStore.setOnToastListener((item) => {
    playToastSound(item.variant);
    if (
      (item.variant === "error" || item.variant === "warning") &&
      typeof item.title === "string" &&
      document.hidden
    ) {
      void sendSystemNotification("Mulverse Safe", item.title);
    }
  });
  const isDesktop = Boolean(
    (globalThis as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__,
  );
  if (!isDesktop) {
    return () => {
      media.removeEventListener("change", syncTheme);
    };
  }
  document.documentElement.classList.add("desktop");

  const handleContextMenu = (event: MouseEvent) => {
    const target = event.target as HTMLElement | null;
    if (target?.closest("input, textarea, select, [contenteditable='true']")) {
      return;
    }
    event.preventDefault();
  };

  document.addEventListener("contextmenu", handleContextMenu, true);
  return () => {
    toastStore.setOnToastListener(null);
    media.removeEventListener("change", syncTheme);
    document.removeEventListener("contextmenu", handleContextMenu, true);
  };
});
</script>

<QueryClientProvider client={queryClient}>
<Toaster />
<div class="flex h-dvh flex-col overflow-hidden bg-background pt-10 text-foreground">
  <TitleBar
    {ar}
    dark={app.dark}
    teamMode={app.teamMode}
    title={pageTitle}
    connected={Boolean(app.accessKey)}
    loading={app.loading}
    showSidebarToggle={!inAuthRoute && routeReady}
    onToggleSidebar={() => {
      window.dispatchEvent(new CustomEvent("safe-toggle-sidebar"));
    }}
    onRefresh={!inAuthRoute && routeReady ? () => void app.refreshSnapshot() : undefined}
    onToggleTheme={() => app.setThemeMode(app.dark ? "light" : "dark")}
    onChangeTeamMode={(mode) => app.setTeamMode(mode)}
    onToggleLanguage={() => void changeAppLocale(ar ? "en" : "ar")}
    onOpenActivation={!inAuthRoute && routeReady ? () => (activationOpen = true) : undefined}
  />

  <main class="min-h-0 flex-1 overflow-hidden">
    {#if !routeReady}
      <div class="grid h-full place-items-center bg-background" role="status" aria-label={l("safe_console_loading")}>
        <AnimatedLogo size={88} />
      </div>
    {:else}
      {@render children()}
    {/if}
  </main>

  <ActivationDialog
    bind:open={activationOpen}
    accessKey={app.accessKey}
    organizationId={app.organizationId}
    organizationName={app.organizationName}
    onSignedIn={(token, name) => {
      app.signInSuccess(token, name);
    }}
    onSwitchOrganization={(orgId, orgName) => app.switchOrganization(orgId, orgName)}
    onSignOut={() => {
      app.signOut();
      void goto("/login");
    }}
  />
</div>
</QueryClientProvider>
