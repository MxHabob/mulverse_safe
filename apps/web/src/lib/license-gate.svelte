<script lang="ts">
import { onMount, type Snippet } from "svelte";
import {
  createMutation,
  createQuery,
  useQueryClient,
} from "@tanstack/svelte-query";
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import {
  activateLicenseKey,
  deactivateLicenseKey,
  extractApiError,
  refreshLicenseState,
  startLicenseTrial,
  type LicenseSummary,
} from "#lib/api/client";
import { safeQueries, safeQueryKeys } from "#lib/core/queries";
import { l } from "#lib/i18n.svelte";

let {
  organizationId = "",
  organizationName = "",
  userName = "",
  requiredFeature = null,
  entitlements = [],
  children,
}: {
  organizationId?: string;
  organizationName?: string;
  userName?: string;
  requiredFeature?: string | null;
  entitlements?: string[];
  children: Snippet;
} = $props();

const qc = useQueryClient();
let productKey = $state("");

const licenseQuery = createQuery(() => ({
  queryKey: safeQueryKeys.license(),
  queryFn: safeQueries.license,
  refetchInterval: 60_000,
}));

const actionMutation = createMutation(() => ({
  mutationFn: (action: () => Promise<LicenseSummary | null>) => action(),
  onSuccess: (next) => {
    qc.setQueryData(safeQueryKeys.license(), next);
    productKey = "";
  },
}));

const license = $derived(licenseQuery.data ?? null);
const busy = $derived(actionMutation.isPending);
const error = $derived(
  actionMutation.error
    ? extractApiError(actionMutation.error, String(actionMutation.error))
    : licenseQuery.error
      ? extractApiError(licenseQuery.error, String(licenseQuery.error))
      : "",
);

const licenseOperational = $derived(
  license !== null && license.is_operational === true,
);

const featureAllowed = $derived(
  !requiredFeature ||
    entitlements.length === 0 ||
    entitlements.includes(requiredFeature) ||
    (license?.enabled_features?.includes(requiredFeature) ?? false),
);

const authorized = $derived(licenseOperational && featureAllowed);

function deactivate() {
  if (!window.confirm(l("safe_license_deactivate_confirm"))) return;
  actionMutation.mutate(() => deactivateLicenseKey());
}

onMount(() => {
  const onUpdated = () => {
    void qc.invalidateQueries({ queryKey: safeQueryKeys.license() });
  };
  window.addEventListener("safe-license-updated", onUpdated);
  return () => {
    window.removeEventListener("safe-license-updated", onUpdated);
  };
});
</script>

{#if authorized}
  {@render children()}
{:else if licenseQuery.isLoading}
  <div class="grid h-full min-h-64 place-content-center bg-background text-sm text-muted-foreground" role="status">
    {l("safe_console_loading")}
  </div>
{:else}
  <div class="grid h-full min-h-0 place-items-center overflow-y-auto bg-background p-4 text-foreground sm:p-8">
    <section class="w-full max-w-lg rounded-xl border border-border bg-card p-6 shadow-sm sm:p-8" aria-labelledby="license-gate-title">
      <div class="grid gap-1.5">
        <h1 id="license-gate-title" class="text-xl font-semibold text-foreground">
          {licenseOperational
            ? (requiredFeature ?? l("safe_license_gate_title"))
            : l("safe_license_gate_title")}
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
      {:else if !license}
        <p class="mt-4 text-xs text-error" role="alert">
          {l("safe_license_unavailable_error")}
        </p>
      {/if}

      <form
        class="mt-5 grid gap-3"
        onsubmit={(event) => {
          event.preventDefault();
          const key = productKey.trim().toUpperCase();
          if (!key) return;
          actionMutation.mutate(() =>
            activateLicenseKey(key, organizationId || undefined, {
              organizationId: organizationId || undefined,
              organizationName: organizationName || undefined,
              adminName: userName || undefined,
            }),
          );
        }}
      >
        <Input
          bind:value={productKey}
          placeholder="SAFE-XXXX-XXXX-XXXX"
          autocomplete="off"
          autocapitalize="characters"
          dir="ltr"
          class="font-mono text-xs uppercase"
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
              actionMutation.mutate(() =>
                startLicenseTrial({
                  organizationId: organizationId || undefined,
                  organizationName: organizationName || undefined,
                  adminName: userName || undefined,
                }),
              )}
          >
            {l("safe_onboarding_start_trial")}
          </Button>
          <Button
            type="button"
            variant="outline"
            disabled={busy}
            onclick={() =>
              actionMutation.mutate(() =>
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
