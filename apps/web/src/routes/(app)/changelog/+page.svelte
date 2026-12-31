<script lang="ts">
import { toast } from "@safe/ui";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import { invokeDesktop } from "#lib/api/client";
import { l } from "#lib/i18n.svelte";

let checking = $state(false);

const releases = [
  {
    version: "v0.1.2",
    date: "2026-12-31",
    current: true,
    items: [
      "Zero-touch agent provisioning & MS-PQV1 trust pinning",
      "Email OTP + TOTP 2FA challenge & active sessions control",
      "Organization members & role-based access management",
      "Dedicated licensing, settings sub-sidebar & status bar controls",
    ],
  },
  {
    version: "v0.1.1",
    date: "2026-12-29",
    current: false,
    items: [
      "Autonomous SOAR policy simulation & PCAP stream inspection",
      "Hardware-backed desktop licensing & trial onboarding",
    ],
  },
] as const;

async function checkUpdates() {
  checking = true;
  try {
    const update = await invokeDesktop<{ available?: boolean; version?: string }>(
      "plugin:updater|check",
    );
    if (update?.available) {
      toast.info(`${l("safe_console_update_available")}: v${update.version ?? ""}`);
    } else if (update) {
      toast.success(l("safe_console_up_to_date"));
    } else {
      toast.info(l("safe_console_updates_desktop_only"));
    }
  } catch {
    toast.info(l("safe_console_updates_desktop_only"));
  } finally {
    checking = false;
  }
}
</script>

<div class="grid gap-4">
  <div class="flex flex-wrap items-center justify-between gap-2">
    <h1 class="text-base font-semibold text-foreground">{l("safe_console_changelog")}</h1>
    <Button variant="outline" size="sm" disabled={checking} onclick={() => void checkUpdates()}>
      {checking ? l("safe_console_loading") : l("safe_console_check_updates")}
    </Button>
  </div>

  {#each releases as rel (rel.version)}
    <Card.Root class="border-border bg-card p-4">
      <div class="flex items-center justify-between gap-2">
        <div class="flex items-center gap-2">
          <span dir="ltr" class="font-mono text-sm font-semibold text-foreground">{rel.version}</span>
          {#if rel.current}
            <Badge variant="default">Current</Badge>
          {/if}
        </div>
        <span dir="ltr" class="text-xs text-muted-foreground">{rel.date}</span>
      </div>
      <ul class="mt-3 grid gap-1.5 text-xs text-muted-foreground">
        {#each rel.items as item (item)}
          <li class="flex items-start gap-2">
            <span class="mt-1.5 size-1 shrink-0 rounded-full bg-brand-accent"></span>
            <span>{item}</span>
          </li>
        {/each}
      </ul>
    </Card.Root>
  {/each}
</div>
