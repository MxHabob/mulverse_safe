<script lang="ts">
import { goto } from "$app/navigation";
import ActivationDialog from "#lib/activation-dialog.svelte";
import { getAppContext } from "#lib/core/app-context.svelte";
import { changeAppLocale, localeState } from "#lib/i18n.svelte";
import SettingsView from "#lib/settings-view.svelte";

const app = getAppContext();
let activationOpen = $state(false);
</script>

<SettingsView
  mode={app.themeMode}
  accessKey={app.accessKey}
  onThemeChange={(value) => app.setThemeMode(value)}
  onLanguageChange={(next) => {
    if (next !== localeState.locale) void changeAppLocale(next);
  }}
  onOpenActivation={() => (activationOpen = true)}
  onEditConnection={() => {
    app.resetOnboarding();
    void goto("/onboarding");
  }}
  onSignOut={() => {
    app.signOut();
    void goto("/login");
  }}
/>

<ActivationDialog
  bind:open={activationOpen}
  accessKey={app.accessKey}
  onSignedIn={(token, name) => {
    app.signInSuccess(token, name);
  }}
  onSignOut={() => {
    app.signOut();
    void goto("/login");
  }}
/>
