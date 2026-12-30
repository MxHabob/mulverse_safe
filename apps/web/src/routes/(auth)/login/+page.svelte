<script lang="ts">
import { goto } from "$app/navigation";
import { getAppContext } from "#lib/core/app-context.svelte";
import LoginView from "#lib/login-view.svelte";

const app = getAppContext();
</script>

<LoginView
  serverUrl={app.serverUrl}
  onSignedIn={(session) => {
    app.completeOnboarding({
      connectionMode: "api",
      accessKey: session.access_token,
      refreshToken: session.refresh_token,
      userName:
        session.user.display_name || session.user.name || session.user.email,
      organizationId: session.organization?.id,
      organizationName: session.organization?.name,
    });
    void goto("/");
  }}
  onRegisterOrg={() => {
    app.resetOnboarding();
    void goto("/onboarding");
  }}
/>
