<script lang="ts">
import { goto } from "$app/navigation";
import { getAppContext } from "#lib/core/app-context.svelte";
import OnboardingFlow from "#lib/onboarding-flow.svelte";

const app = getAppContext();
</script>

<OnboardingFlow
  onGoToLogin={() => {
    void goto("/login");
  }}
  onComplete={(result) => {
    if (result.teamMode) {
      app.setTeamMode(result.teamMode);
    }
    app.completeOnboarding(result);
    void goto("/");
  }}
/>
