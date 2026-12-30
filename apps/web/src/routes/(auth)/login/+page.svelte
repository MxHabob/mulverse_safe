<script lang="ts">
import { goto } from "$app/navigation";
import {
  getSessionOrganizationId,
  getSessionRole,
  getSessionUserName,
} from "#lib/api/client";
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
      userName: getSessionUserName(session),
      userRole: getSessionRole(session) || undefined,
      organizationId: getSessionOrganizationId(session) || undefined,
      organizationName: session.organization?.name,
    });
    void goto("/");
  }}
  onRegisterOrg={() => {
    app.resetOnboarding();
    void goto("/onboarding");
  }}
/>
