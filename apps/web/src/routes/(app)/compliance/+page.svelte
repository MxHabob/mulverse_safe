<script lang="ts">
import ComplianceAudit from "#lib/compliance-audit.svelte";
import { getAppContext } from "#lib/core/app-context.svelte";

const app = getAppContext();
</script>

<ComplianceAudit accessKey={app.accessKey} />
