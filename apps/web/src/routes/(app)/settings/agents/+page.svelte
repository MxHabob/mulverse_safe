<script lang="ts">
import { Download } from "@safe/icons/svelte";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import AgentDeployDialog from "#lib/agent-deploy-dialog.svelte";
import { getAppContext } from "#lib/core/app-context.svelte";
import { l } from "#lib/i18n.svelte";
import SettingsFieldRow from "#lib/shared/settings-field-row.svelte";
import SettingsSection from "#lib/shared/settings-section.svelte";

const app = getAppContext();
let deployOpen = $state(false);
</script>

<SettingsSection>
  <SettingsFieldRow
    label={l("safe_agent_deploy_title")}
    description={l("safe_agent_deploy_desc")}
  >
    <div class="flex flex-wrap items-center gap-2">
      <Badge variant="default">{l("safe_agent_pq_pinned")}</Badge>
      <Badge variant="outline">
        {app.snapshot?.devices.length ?? 0} {l("safe_console_devices")}
      </Badge>
    </div>
    {#snippet action()}
      <Button size="sm" onclick={() => (deployOpen = true)}>
        <Download size={14} class="me-1.5" />
        {l("safe_agent_deploy_button")}
      </Button>
    {/snippet}
  </SettingsFieldRow>
</SettingsSection>

<AgentDeployDialog
  bind:open={deployOpen}
  accessKey={app.accessKey}
  organizationId={app.organizationId}
  serverUrl={app.serverUrl}
/>
