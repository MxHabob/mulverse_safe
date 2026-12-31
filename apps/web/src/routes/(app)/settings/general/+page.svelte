<script lang="ts">
import { Button } from "@safe/ui/button";
import * as Select from "@safe/ui/select";
import { invokeDesktop } from "#lib/api/client";
import { getAppContext } from "#lib/core/app-context.svelte";
import { changeAppLocale, l, localeState } from "#lib/i18n.svelte";
import SettingsFieldRow from "#lib/shared/settings-field-row.svelte";
import SettingsSection from "#lib/shared/settings-section.svelte";

const app = getAppContext();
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

<SettingsSection>
  <SettingsFieldRow label={l("safe_console_appearance")}>
    <Select.Root
      type="single"
      value={app.themeMode}
      onValueChange={(v) => {
        if (v) app.setThemeMode(v);
      }}
    >
      <Select.Trigger class="w-48">
        <span>
          {app.themeMode === "system"
            ? l("safe_console_system")
            : app.themeMode === "dark"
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
        onclick={() => {
          if (localeState.locale !== "ar") void changeAppLocale("ar");
        }}
      >
        العربية
      </Button>
      <Button
        type="button"
        variant="outline"
        class={localeState.locale === "en"
          ? "h-9 justify-start border-primary bg-accent text-accent-foreground"
          : "h-9 justify-start"}
        onclick={() => {
          if (localeState.locale !== "en") void changeAppLocale("en");
        }}
      >
        English
      </Button>
    </div>
  </SettingsFieldRow>

  <SettingsFieldRow label={l("safe_console_app_updates")}>
    {#if updateMessage}
      <p class="text-xs text-muted-foreground">{updateMessage}</p>
    {/if}
    {#snippet action()}
      <Button
        variant="outline"
        size="sm"
        disabled={checkingUpdate}
        onclick={() => void handleCheckUpdates()}
      >
        {checkingUpdate ? l("safe_console_loading") : l("safe_console_check_updates")}
      </Button>
    {/snippet}
  </SettingsFieldRow>
</SettingsSection>
