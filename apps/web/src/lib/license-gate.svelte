<script lang="ts">
import { onMount, type Snippet } from "svelte";
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import {
  activateLicenseKey,
  deactivateLicenseKey,
  fetchLicenseSummary,
  refreshLicenseState,
  startLicenseTrial,
  type LicenseSummary,
} from "#lib/api/client";
import { l } from "#lib/i18n.svelte";

let {
  organizationId = "",
  requiredFeature = null,
  entitlements = [],
  children,
}: {
  organizationId?: string;
  requiredFeature?: string | null;
  entitlements?: string[];
  children: Snippet;
} = $props();

let license = $state<LicenseSummary | null>(null);
let productKey = $state("");
let loading = $state(true);
let busy = $state(false);
let error = $state("");

const authorized = $derived(
  license === null ||
    (license.is_operational !== false &&
      (!requiredFeature ||
        entitlements.length === 0 ||
        entitlements.includes(requiredFeature))),
);

async function loadLicense() {
  try {
    license = await fetchLicenseSummary();
    error = "";
  } catch (err) {
    error = err instanceof Error ? err.message : String(err);
  } finally {
    loading = false;
  }
}

async function runAction(action: () => Promise<LicenseSummary | null>) {
  busy = true;
  error = "";
  try {
    license = await action();
    productKey = "";
  } catch (err) {
    error = err instanceof Error ? err.message : String(err);
  } finally {
    busy = false;
  }
}

function deactivate() {
  if (!window.confirm(l("safe_license_deactivate_confirm"))) return;
  void runAction(() => deactivateLicenseKey());
}

onMount(() => {
  void loadLicense();
  const refresh = () => void loadLicense();
  window.addEventListener("safe-license-updated", refresh);
  const timer = window.setInterval(() => void loadLicense(), 60_000);
  return () => {
    window.clearInterval(timer);
    window.removeEventListener("safe-license-updated", refresh);
  };
});
</script>

{#if authorized}
  {@render children()}
{:else if loading}
  <div class="grid h-full min-h-64 place-content-center bg-background text-sm text-muted-foreground" role="status">
    {l("safe_console_loading")}
  </div>
{:else}
  <div class="grid h-full min-h-0 place-items-center overflow-y-auto bg-background p-4 text-foreground sm:p-8">
    <section class="w-full max-w-lg rounded-xl border border-border bg-card p-6 shadow-sm sm:p-8" aria-labelledby="license-gate-title">
      <div class="grid gap-1.5">
        <h1 id="license-gate-title" class="text-xl font-semibold text-foreground">
          {l("safe_license_gate_title")}
        </h1>
        <p class="text-sm text-muted-foreground">
          {l("safe_license_gate_desc")}
        </p>
      </div>

      {#if license}
        <div class="mt-5 grid gap-2 rounded-lg bg-muted/40 p-4 text-sm">
          <p class="flex justify-between gap-4">
            <span class="text-muted-foreground">{l("safe_console_license_status")}</span>
            <span class="font-medium capitalize">{license.state}</span>
          </p>
          {#if license.plan_code}
            <p class="flex justify-between gap-4">
              <span class="text-muted-foreground">{l("safe_console_col_package")}</span>
              <span class="font-medium">{license.plan_code}</span>
            </p>
          {/if}
          {#if license.is_trial && license.trial_days_remaining != null}
            <p class="flex justify-between gap-4">
              <span class="text-muted-foreground">{l("safe_license_trial_days")}</span>
              <span class="font-medium tabular-nums">{license.trial_days_remaining}</span>
            </p>
          {/if}
        </div>
      {/if}

      {#if error}
        <p class="mt-4 text-xs text-error" role="alert">{error}</p>
      {/if}

      <form
        class="mt-5 grid gap-3"
        onsubmit={(event) => {
          event.preventDefault();
          void runAction(() =>
            activateLicenseKey(productKey.trim(), organizationId || undefined),
          );
        }}
      >
        <Input
          bind:value={productKey}
          placeholder="SAFE-XXXX-XXXX-XXXX"
          autocomplete="off"
          autocapitalize="characters"
          dir="ltr"
          class="font-mono text-xs"
          disabled={busy}
        />
        <div class="flex flex-wrap gap-2">
          <Button type="submit" disabled={!productKey.trim() || busy}>
            {busy ? l("safe_console_activating") : l("safe_console_activate")}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onclick={() =>
              void runAction(() =>
                startLicenseTrial(organizationId || undefined),
              )}
          >
            {l("safe_onboarding_start_trial")}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onclick={() =>
              void runAction(() =>
                refreshLicenseState(organizationId || undefined),
              )}
          >
            {l("safe_license_refresh")}
          </Button>
          {#if license?.is_operational}
            <Button type="button" variant="ghost" disabled={busy} onclick={deactivate}>
              {l("safe_license_deactivate")}
            </Button>
          {/if}
        </div>
      </form>
    </section>
  </div>
{/if}
