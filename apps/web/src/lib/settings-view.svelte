<script lang="ts">
import { createQuery } from "@tanstack/svelte-query";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import * as Select from "@safe/ui/select";
import { apiUrl, invokeDesktop } from "#lib/api/client";
import { safeQueries, safeQueryKeys } from "#lib/core/queries";
import { l, localeState } from "#lib/i18n.svelte";
import SettingsFieldRow from "#lib/shared/settings-field-row.svelte";
import SettingsSection from "#lib/shared/settings-section.svelte";

let {
  mode,
  accessKey,
  onThemeChange,
  onLanguageChange,
  onOpenActivation,
  onEditConnection,
  onSignOut,
}: {
  mode: string;
  accessKey: string;
  onThemeChange: (value: string) => void;
  onLanguageChange: (locale: "ar" | "en") => void;
  onOpenActivation: () => void;
  onEditConnection?: () => void;
  onSignOut: () => void;
} = $props();

const licenseQuery = createQuery(() => ({
  queryKey: safeQueryKeys.license(),
  queryFn: safeQueries.license,
}));

const license = $derived(licenseQuery.data ?? null);
let checkingUpdate = $state(false);
let updateMessage = $state("");

async function handleCheckUpdates() {
  checkingUpdate = true;
  updateMessage = "";
  try {
    const update = await invokeDesktop<{
      available?: boolean;
      version?: string;
    }>("plugin:updater|check");
    if (update?.available) {
      updateMessage = `${l("safe_console_update_available")}: v${update.version ?? ""}`;
    } else if (update) {
      updateMessage = l("safe_console_up_to_date");
    } else {
      updateMessage = l("safe_console_updates_desktop_only");
    }
  } catch {
    updateMessage = l("safe_console_updates_desktop_only");
  } finally {
    checkingUpdate = false;
  }
}
</script>

<div class="grid gap-4">
  <SettingsSection>
    <SettingsFieldRow label={l("safe_console_appearance")}>
      <Select.Root
        type="single"
        value={mode}
        onValueChange={(v) => {
          if (v) onThemeChange(v);
        }}
      >
        <Select.Trigger class="w-48">
          <span>
            {mode === "system"
              ? l("safe_console_system")
              : mode === "dark"
                ? l("safe_console_dark")
                : l("safe_console_light")}
          </span>
        </Select.Trigger>
        <Select.Content>
          <Select.Item value="system">{l("safe_console_system")}</Select.Item>
          <Select.Item value="dark">{l("safe_console_dark")}</Select.Item>
          <Select.Item value="light">{l("safe_console_light")}</Select.Item>
        </Select.Content>
      </Select.Root>
    </SettingsFieldRow>

    <SettingsFieldRow label={l("safe_console_language")}>
      <div class="grid w-full max-w-md gap-2 sm:grid-cols-2">
        <Button
          type="button"
          variant="outline"
          class={localeState.locale === "ar"
            ? "h-9 justify-start border-primary bg-accent text-accent-foreground"
            : "h-9 justify-start"}
          onclick={() => onLanguageChange("ar")}
        >
          العربية
        </Button>
        <Button
          type="button"
          variant="outline"
          class={localeState.locale === "en"
            ? "h-9 justify-start border-primary bg-accent text-accent-foreground"
            : "h-9 justify-start"}
          onclick={() => onLanguageChange("en")}
        >
          English
        </Button>
      </div>
    </SettingsFieldRow>
  </SettingsSection>

  <SettingsSection>
    <SettingsFieldRow
      label={l("safe_console_org_server")}
      copyValue={apiUrl}
      copyLabel={l("safe_console_copy")}
      copiedLabel={l("safe_console_copied")}
    >
      <Input value={apiUrl} readonly dir="ltr" class="font-mono text-xs" />
    </SettingsFieldRow>

    <SettingsFieldRow label={l("safe_console_license_and_connection")}>
      <div class="flex flex-wrap items-center gap-2">
        {#if license}
          <Badge variant={license.state === "active" ? "default" : "outline"}>
            {[license.plan_code, license.state].filter(Boolean).join(" · ")}
          </Badge>
        {/if}
        <Badge variant={accessKey ? "default" : "outline"}>
          {accessKey
            ? l("safe_console_connected_org")
            : l("safe_console_local_mode")}
        </Badge>
      </div>
      {#snippet action()}
        <div class="flex flex-wrap items-center gap-2">
          {#if onEditConnection}
            <Button variant="outline" size="sm" onclick={onEditConnection}>
              {l("safe_auth_edit_connection")}
            </Button>
          {/if}
          {#if accessKey}
            <Button variant="outline" size="sm" onclick={onSignOut}>
              {l("safe_auth_sign_out")}
            </Button>
          {/if}
          <Button size="sm" onclick={onOpenActivation}>
            {l("safe_console_activate_and_connect")}
          </Button>
        </div>
      {/snippet}
    </SettingsFieldRow>

    <SettingsFieldRow label={l("safe_console_app_updates")}>
      {#if updateMessage}
        <p class="text-xs text-muted-foreground">{updateMessage}</p>
      {/if}
      {#snippet action()}
        <Button variant="outline" size="sm" disabled={checkingUpdate} onclick={handleCheckUpdates}>
          {checkingUpdate ? l("safe_console_checking_updates") : l("safe_console_check_updates")}
        </Button>
      {/snippet}
    </SettingsFieldRow>
  </SettingsSection>
</div>
