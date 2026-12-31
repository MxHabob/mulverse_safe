<script lang="ts">
import { toast } from "@safe/ui";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import { onMount } from "svelte";
import {
  acknowledgePostUpdateChangelog,
  checkDesktopAppUpdate,
  fetchAppReleaseInfo,
  installDesktopAppUpdate,
  type ReleaseNoteEntry,
} from "#lib/core/app-release";
import { l, localeState } from "#lib/i18n.svelte";

let checking = $state(false);
let installing = $state(false);
let currentVersion = $state("");
let releases = $state<ReleaseNoteEntry[]>([]);
let availableVersion = $state<string | null>(null);

onMount(() => {
  void fetchAppReleaseInfo().then((info) => {
    currentVersion = info.version;
    releases = info.notes.releases;
    acknowledgePostUpdateChangelog(info.version);
  });
});

async function checkUpdates() {
  if (availableVersion) {
    installing = true;
    try {
      await installDesktopAppUpdate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      installing = false;
    }
    return;
  }

  checking = true;
  try {
    const res = await checkDesktopAppUpdate();
    if (res.status === "available") {
      availableVersion = res.version || null;
      toast.info(`${l("safe_console_update_available")}: v${res.version}`);
    } else if (res.status === "up_to_date") {
      toast.success(l("safe_console_up_to_date"));
    } else if (res.status === "not_desktop") {
      toast.info(l("safe_console_updates_desktop_only"));
    } else {
      toast.error(res.message);
    }
  } finally {
    checking = false;
  }
}
</script>

<div class="grid gap-4">
  <div class="flex flex-wrap items-center justify-between gap-2">
    <h1 class="text-base font-semibold text-foreground">{l("safe_console_changelog")}</h1>
    <Button
      variant="outline"
      size="sm"
      disabled={checking || installing}
      onclick={() => void checkUpdates()}
    >
      {checking || installing
        ? l("safe_console_loading")
        : availableVersion
          ? `v${availableVersion}`
          : l("safe_console_check_updates")}
    </Button>
  </div>

  {#each releases as rel (rel.version)}
    <Card.Root class="border-border bg-card p-4">
      <div class="flex items-center justify-between gap-2">
        <div class="flex items-center gap-2">
          <span dir="ltr" class="font-mono text-sm font-semibold text-foreground">
            v{rel.version}
          </span>
          {#if rel.version === currentVersion}
            <Badge variant="default">
              {localeState.locale === "ar" ? "الحالي" : "Current"}
            </Badge>
          {/if}
        </div>
        <span dir="ltr" class="text-xs text-muted-foreground">{rel.releaseDate}</span>
      </div>
      {#if rel.title}
        <p class="mt-1.5 text-xs font-medium text-foreground">{rel.title}</p>
      {/if}
      <div class="mt-3 grid gap-3">
        {#each rel.sections as sec, sIdx (`${rel.version}-${sIdx}-${sec.title}`)}
          <div class="grid gap-1.5">
            <span class="text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              {sec.title}
            </span>
            <ul class="grid gap-1.5 text-xs text-muted-foreground">
              {#each sec.items as item, iIdx (`${rel.version}-${sIdx}-${iIdx}-${item.title}`)}
                <li class="flex items-start gap-2">
                  <span class="mt-1.5 size-1 shrink-0 rounded-full bg-brand-accent"></span>
                  <span>
                    <strong class="font-medium text-foreground">{item.title}:</strong>
                    {" "}{item.description}
                  </span>
                </li>
              {/each}
            </ul>
          </div>
        {/each}
      </div>
    </Card.Root>
  {/each}
</div>
