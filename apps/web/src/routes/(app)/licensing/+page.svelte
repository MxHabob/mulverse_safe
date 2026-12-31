<script lang="ts">
import {
  createMutation,
  createQuery,
  useQueryClient,
} from "@tanstack/svelte-query";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import * as Card from "@safe/ui/card";
import { Input } from "@safe/ui/input";
import {
  activateLicenseKey,
  deactivateLicenseKey,
  extractApiError,
  listUserOrganizations,
  refreshLicenseState,
  startLicenseTrial,
  type LicenseSummary,
} from "#lib/api/client";
import { getAppContext } from "#lib/core/app-context.svelte";
import { safeQueries, safeQueryKeys } from "#lib/core/queries";
import { l } from "#lib/i18n.svelte";
import SettingsFieldRow from "#lib/shared/settings-field-row.svelte";
import SettingsSection from "#lib/shared/settings-section.svelte";

const app = getAppContext();
const qc = useQueryClient();

const licenseQuery = createQuery(() => ({
  queryKey: safeQueryKeys.license(),
  queryFn: safeQueries.license,
}));

const orgsQuery = createQuery(() => ({
  queryKey: safeQueryKeys.organizations(app.accessKey),
  queryFn: listUserOrganizations,
  enabled: Boolean(app.accessKey),
}));

const license = $derived(licenseQuery.data ?? null);
const activeOrg = $derived(
  orgsQuery.data?.find((o) => o.id === app.organizationId) ?? null,
);

let productKey = $state("");
let licenseMessage = $state("");

const licenseActionMutation = createMutation(() => ({
  mutationFn: (action: () => Promise<LicenseSummary | null>) => action(),
  onSuccess: (next) => {
    qc.setQueryData(safeQueryKeys.license(), next);
  },
}));

const licenseError = $derived(
  licenseActionMutation.error
    ? extractApiError(licenseActionMutation.error, l("safe_license_unavailable_error"))
    : "",
);

function handleActivateKey(e: Event) {
  e.preventDefault();
  const key = productKey.trim().toUpperCase();
  if (!key) return;
  licenseMessage = "";
  licenseActionMutation.mutate(
    () =>
      activateLicenseKey(key, app.organizationId || undefined, {
        organizationId: app.organizationId || undefined,
        organizationName: app.organizationName || activeOrg?.name || undefined,
        adminName: app.userName || undefined,
      }),
    {
      onSuccess: () => {
        productKey = "";
        licenseMessage = l("safe_console_license_activated");
      },
    },
  );
}

function handleStartTrial() {
  licenseMessage = "";
  licenseActionMutation.mutate(() =>
    startLicenseTrial({
      organizationId: app.organizationId || undefined,
      organizationName: app.organizationName || activeOrg?.name || undefined,
      adminName: app.userName || undefined,
    }),
  );
}

function handleRefreshLicense() {
  licenseMessage = "";
  licenseActionMutation.mutate(() =>
    refreshLicenseState(app.organizationId || undefined),
  );
}

function handleDeactivateLicense() {
  if (!window.confirm(l("safe_license_deactivate_confirm"))) return;
  licenseMessage = "";
  licenseActionMutation.mutate(() => deactivateLicenseKey());
}
</script>

<div class="grid gap-4">
  <Card.Root class="border-border bg-card p-5">
    <div class="flex flex-wrap items-start justify-between gap-4">
      <div class="grid gap-1">
        <div class="flex flex-wrap items-center gap-2">
          <h2 class="text-base font-semibold text-foreground">
            {license?.plan_code || "Mulverse Safe"}
          </h2>
          <Badge variant={license?.is_operational ? "default" : "outline"}>
            {license?.state || l("safe_console_loading")}
          </Badge>
          {#if license?.is_trial && license.trial_days_remaining != null}
            <Badge variant="outline">
              {l("safe_license_trial_days")}: {license.trial_days_remaining}
            </Badge>
          {/if}
        </div>
        <p class="text-xs text-muted-foreground">
          {l("safe_license_gate_desc")}
        </p>
      </div>

      <div class="flex flex-wrap items-center gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={licenseActionMutation.isPending}
          onclick={handleRefreshLicense}
        >
          {l("safe_license_refresh")}
        </Button>
        {#if !license?.is_operational}
          <Button
            variant="outline"
            size="sm"
            disabled={licenseActionMutation.isPending}
            onclick={handleStartTrial}
          >
            {l("safe_onboarding_start_trial")}
          </Button>
        {:else}
          <Button
            variant="outline"
            size="sm"
            disabled={licenseActionMutation.isPending}
            onclick={handleDeactivateLicense}
          >
            {l("safe_license_deactivate")}
          </Button>
        {/if}
      </div>
    </div>

    {#if license?.enabled_features?.length}
      <div class="mt-4 border-t border-border pt-4">
        <p class="mb-2 text-xs font-medium text-muted-foreground">
          {l("safe_license_features")}
        </p>
        <div class="flex flex-wrap gap-1.5">
          {#each license.enabled_features as feat (feat)}
            <Badge variant="outline" class="font-mono text-[11px]">{feat}</Badge>
          {/each}
        </div>
      </div>
    {/if}

    {#if licenseError}
      <p class="mt-3 text-xs text-error" role="alert">{licenseError}</p>
    {/if}
    {#if licenseMessage}
      <p class="mt-3 text-xs text-emerald-500">{licenseMessage}</p>
    {/if}
  </Card.Root>

  <SettingsSection>
    <SettingsFieldRow
      label={l("safe_console_installation_id")}
      copyValue={license?.installation_id}
      copyLabel={l("safe_console_copy")}
      copiedLabel={l("safe_console_copied")}
    >
      <Input
        value={license?.installation_id || "—"}
        readonly
        dir="ltr"
        class="max-w-md font-mono text-xs"
      />
    </SettingsFieldRow>

    <SettingsFieldRow label={l("safe_console_product_key")}>
      <form class="flex max-w-md items-center gap-2" onsubmit={handleActivateKey}>
        <Input
          placeholder="SAFE-XXXX-XXXX-XXXX"
          bind:value={productKey}
          dir="ltr"
          class="font-mono text-xs"
        />
        <Button
          type="submit"
          size="sm"
          disabled={licenseActionMutation.isPending || !productKey.trim()}
        >
          {licenseActionMutation.isPending
            ? l("safe_console_activating")
            : l("safe_console_activate")}
        </Button>
      </form>
    </SettingsFieldRow>
  </SettingsSection>
</div>
