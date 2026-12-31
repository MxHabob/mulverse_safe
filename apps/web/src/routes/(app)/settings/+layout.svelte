<script lang="ts">
import { page } from "$app/state";
import { Computer, Settings, ShieldCheck, User } from "@safe/icons/svelte";
import * as Resizable from "@safe/ui/resizable";
import { l } from "#lib/i18n.svelte";

let { children } = $props();

const navItems = $derived([
  {
    href: "/settings/organization",
    label: l("safe_settings_nav_organization"),
    icon: User,
  },
  {
    href: "/settings/members",
    label: l("safe_settings_nav_members"),
    icon: User,
  },
  {
    href: "/settings/agents",
    label: l("safe_settings_nav_agents"),
    icon: Computer,
  },
  {
    href: "/settings/security",
    label: l("safe_settings_nav_security"),
    icon: ShieldCheck,
  },
  {
    href: "/settings/general",
    label: l("safe_settings_nav_general"),
    icon: Settings,
  },
]);

const currentPath = $derived(page.url.pathname);
</script>

<div class="flex h-full min-h-0 w-full flex-col lg:hidden">
  <nav class="flex gap-1 overflow-x-auto border-b border-border px-3 py-2">
    {#each navItems as item (item.href)}
      {@const Icon = item.icon}
      {@const active =
        currentPath === item.href ||
        (item.href === "/settings/organization" && currentPath === "/settings")}
      <a
        href={item.href}
        class={[
          "flex shrink-0 items-center gap-2 rounded-md px-3 py-1.5 text-xs font-medium transition-colors",
          active
            ? "bg-primary/10 text-primary"
            : "text-muted-foreground hover:bg-muted/50 hover:text-foreground",
        ]}
      >
        <Icon size={14} />
        <span>{item.label}</span>
      </a>
    {/each}
  </nav>
  <div class="min-h-0 flex-1 overflow-y-auto p-4">
    <div class="grid w-full gap-4">
      {@render children()}
    </div>
  </div>
</div>

<Resizable.PaneGroup direction="horizontal" class="hidden h-full min-h-0 w-full lg:flex">
  <Resizable.Pane defaultSize={18} minSize={13} maxSize={30} class="min-h-0">
    <aside class="flex h-full flex-col gap-1 overflow-y-auto px-2.5 py-4">
      <p class="px-2.5 pb-1.5 text-[11px] font-medium text-muted-foreground">
        {l("safe_console_settings")}
      </p>
      {#each navItems as item (item.href)}
        {@const Icon = item.icon}
        {@const active =
          currentPath === item.href ||
          (item.href === "/settings/organization" && currentPath === "/settings")}
        <a
          href={item.href}
          class={[
            "flex items-center gap-2.5 rounded-md px-2.5 py-2 text-xs font-medium transition-colors",
            active
              ? "bg-primary/10 text-primary"
              : "text-muted-foreground hover:bg-muted/50 hover:text-foreground",
          ]}
        >
          <Icon size={15} />
          <span class="truncate">{item.label}</span>
        </a>
      {/each}
    </aside>
  </Resizable.Pane>

  <Resizable.Handle withHandle />

  <Resizable.Pane defaultSize={82} minSize={50} class="min-h-0">
    <div class="h-full w-full overflow-y-auto p-5 sm:p-6">
      <div class="grid w-full gap-4">
        {@render children()}
      </div>
    </div>
  </Resizable.Pane>
</Resizable.PaneGroup>
