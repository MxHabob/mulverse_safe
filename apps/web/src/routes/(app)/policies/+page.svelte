<script lang="ts">
import { getAppContext } from "#lib/core/app-context.svelte";
import { localeState } from "#lib/i18n.svelte";
import PoliciesSandbox from "#lib/policies-sandbox.svelte";
import SocTools from "#lib/soc-tools.svelte";

const app = getAppContext();
let ar = $derived(localeState.locale === "ar");
</script>

<PoliciesSandbox accessKey={app.accessKey} />
<SocTools accessKey={app.accessKey} {ar} mode="rules" />
