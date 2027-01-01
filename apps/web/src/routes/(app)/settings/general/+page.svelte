<script lang="ts">
import { toast } from "@safe/ui";
import { Button } from "@safe/ui/button";
import * as Select from "@safe/ui/select";
import { getAppContext } from "#lib/core/app-context.svelte";
import {
  checkDesktopAppUpdate,
  installDesktopAppUpdate,
} from "#lib/core/app-release";
import {
  getNotificationsEnabled,
  getSoundEnabled,
  playToastSound,
  setNotificationsEnabled,
  setSoundEnabled,
} from "#lib/core/feedback";
import { changeAppLocale, l, localeState } from "#lib/i18n.svelte";
import SettingsFieldRow from "#lib/shared/settings-field-row.svelte";
import SettingsSection from "#lib/shared/settings-section.svelte";

const app = getAppContext();
let checkingUpdate = $state(false);
let installingUpdate = $state(false);
let availableVersion = $state<string | null>(null);
let updateMessage = $state("");
let soundEnabled = $state(getSoundEnabled());
let notificationsEnabled = $state(getNotificationsEnabled());

async function handleCheckUpdates() {
  if (availableVersion) {
    installingUpdate = true;
    try {
      await installDesktopAppUpdate();
    } catch (err) {
      toast.error(err instanceof Error ? err.message : String(err));
    } finally {
      installingUpdate = false;
    }
    return;
  }

  checkingUpdate = true;
  updateMessage = "";
  try {
    const res = await checkDesktopAppUpdate();
    if (res.status === "available") {
      availableVersion = res.version || null;
      updateMessage = `${l("safe_console_update_available")}: v${res.version}`;
      toast.info(updateMessage);
    } else if (res.status === "up_to_date") {
      updateMessage = l("safe_console_up_to_date");
      toast.success(updateMessage);
    } else if (res.status === "not_desktop") {
      updateMessage = l("safe_console_updates_desktop_only");
      toast.info(updateMessage);
    } else {
      updateMessage = res.message;
      toast.error(res.message);
    }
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

  <SettingsFieldRow label={l("settings_sounds_toasts")}>
    {#snippet action()}
      <div class="flex items-center gap-2">
        <Button
          type="button"
          variant="outline"
          size="sm"
          onclick={() => {
            playToastSound("success");
            toast.success(l("settings_sounds_test"));
          }}
        >
          {l("settings_sounds_test")}
        </Button>
        <Button
          type="button"
          variant={soundEnabled ? "default" : "outline"}
          size="sm"
          onclick={() => {
            soundEnabled = !soundEnabled;
            setSoundEnabled(soundEnabled);
            if (soundEnabled) playToastSound("info");
          }}
        >
          {soundEnabled ? l("safe_console_live") : l("safe_security_2fa_disabled")}
        </Button>
      </div>
    {/snippet}
  </SettingsFieldRow>

  <SettingsFieldRow label={l("settings_sounds_notifications")}>
    {#snippet action()}
      <Button
        type="button"
        variant={notificationsEnabled ? "default" : "outline"}
        size="sm"
        onclick={() => {
          notificationsEnabled = !notificationsEnabled;
          setNotificationsEnabled(notificationsEnabled);
        }}
      >
        {notificationsEnabled ? l("safe_console_live") : l("safe_security_2fa_disabled")}
      </Button>
    {/snippet}
  </SettingsFieldRow>

  <SettingsFieldRow label={l("safe_console_app_updates")}>
    {#if updateMessage}
      <p class="text-xs text-muted-foreground">{updateMessage}</p>
    {/if}
    {#snippet action()}
      <Button
        variant="outline"
        size="sm"
        disabled={checkingUpdate || installingUpdate}
        onclick={() => void handleCheckUpdates()}
      >
        {checkingUpdate || installingUpdate
          ? l("safe_console_loading")
          : availableVersion
            ? `v${availableVersion}`
            : l("safe_console_check_updates")}
      </Button>
    {/snippet}
  </SettingsFieldRow>
</SettingsSection>
