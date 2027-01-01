<script lang="ts">
import {
  createMutation,
  createQuery,
  useQueryClient,
} from "@tanstack/svelte-query";
import { toast } from "@safe/ui";
import { Badge } from "@safe/ui/badge";
import { Button } from "@safe/ui/button";
import { OtpInput } from "@safe/ui/otp-input";
import {
  disable2fa,
  enable2fa,
  extractApiError,
  get2faStatus,
  listActiveSessions,
  revokeActiveSession,
  revokeOtherActiveSessions,
  setup2fa,
  type TotpSetupInfo,
} from "#lib/api/client";
import { getAppContext } from "#lib/core/app-context.svelte";
import { safeQueryKeys } from "#lib/core/queries";
import { l, localeState } from "#lib/i18n.svelte";
import SettingsFieldRow from "#lib/shared/settings-field-row.svelte";
import SettingsSection from "#lib/shared/settings-section.svelte";

const app = getAppContext();
const qc = useQueryClient();
const ar = $derived(localeState.locale === "ar");

let totpSetup = $state<TotpSetupInfo | null>(null);
let totpCode = $state("");
let hasSecurityError = $state(false);

const initials = $derived(
  (app.userName.trim().slice(0, 2) || "U").toUpperCase(),
);

const twoFaQuery = createQuery(() => ({
  queryKey: safeQueryKeys.twoFaStatus(app.accessKey),
  queryFn: () => get2faStatus(app.accessKey),
  enabled: Boolean(app.accessKey),
}));

const sessionsQuery = createQuery(() => ({
  queryKey: safeQueryKeys.sessions(app.accessKey),
  queryFn: () => listActiveSessions(app.accessKey),
  enabled: Boolean(app.accessKey),
}));

const setup2faMutation = createMutation(() => ({
  mutationFn: () => setup2fa(app.accessKey),
  onSuccess: (data) => {
    totpSetup = data;
    hasSecurityError = false;
  },
  onError: (err) => {
    toast.error(extractApiError(err, "Failed to initiate 2FA setup"));
  },
}));

const enable2faMutation = createMutation(() => ({
  mutationFn: (code: string) => enable2fa(app.accessKey, code),
  onSuccess: () => {
    totpSetup = null;
    totpCode = "";
    hasSecurityError = false;
    void qc.invalidateQueries({
      queryKey: safeQueryKeys.twoFaStatus(app.accessKey),
    });
  },
  onError: (err) => {
    hasSecurityError = true;
    toast.error(extractApiError(err, "Invalid 2FA code"));
  },
}));

const disable2faMutation = createMutation(() => ({
  mutationFn: (code: string) => disable2fa(app.accessKey, code),
  onSuccess: () => {
    totpCode = "";
    hasSecurityError = false;
    void qc.invalidateQueries({
      queryKey: safeQueryKeys.twoFaStatus(app.accessKey),
    });
  },
  onError: (err) => {
    hasSecurityError = true;
    toast.error(extractApiError(err, "Invalid 2FA code"));
  },
}));

const revokeSessionMutation = createMutation(() => ({
  mutationFn: (id: string) => revokeActiveSession(app.accessKey, id),
  onSuccess: () => {
    void qc.invalidateQueries({
      queryKey: safeQueryKeys.sessions(app.accessKey),
    });
  },
}));

const revokeOtherSessionsMutation = createMutation(() => ({
  mutationFn: () => revokeOtherActiveSessions(app.accessKey),
  onSuccess: () => {
    void qc.invalidateQueries({
      queryKey: safeQueryKeys.sessions(app.accessKey),
    });
  },
}));
</script>

<div class="grid gap-4">
  <SettingsSection>
    <SettingsFieldRow
      label={app.userName || (ar ? "المستخدم" : "User")}
      description={app.organizationName || undefined}
    >
      <div class="flex items-center gap-3">
        <span
          class="flex size-10 shrink-0 items-center justify-center rounded-full bg-brand-tint text-sm font-semibold text-brand-text"
        >
          {initials}
        </span>
        <div class="flex flex-wrap items-center gap-2">
          {#if app.userRole}
            <Badge variant="outline">{app.userRole}</Badge>
          {/if}
        </div>
      </div>
      {#snippet action()}
        <Button
          variant="outline"
          size="sm"
          class="text-error hover:text-error"
          onclick={() => void app.signOut()}
        >
          {ar ? "تسجيل الخروج" : "Sign out"}
        </Button>
      {/snippet}
    </SettingsFieldRow>
  </SettingsSection>

  <SettingsSection>
    <SettingsFieldRow label={l("safe_security_email_otp")}>
      <Badge variant="default">{l("safe_security_2fa_enabled")}</Badge>
    </SettingsFieldRow>

    <SettingsFieldRow label={l("safe_security_2fa_title")}>
      <div class="grid gap-2.5">
        <div class="flex flex-wrap items-center gap-2">
          <Badge variant={twoFaQuery.data?.enabled ? "default" : "outline"}>
            {twoFaQuery.data?.enabled
              ? l("safe_security_2fa_enabled")
              : l("safe_security_2fa_disabled")}
          </Badge>
        </div>

        {#if totpSetup}
          <div class="grid gap-2 rounded-md border border-border bg-muted/30 p-3 text-xs">
            <div class="flex flex-wrap items-center justify-between gap-2">
              <span class="text-muted-foreground">{l("safe_security_2fa_secret")}</span>
              <code dir="ltr" class="font-mono font-semibold text-foreground">{totpSetup.secret}</code>
            </div>
            <form
              class="flex flex-wrap items-center gap-3"
              onsubmit={(e) => {
                e.preventDefault();
                if (!totpCode.trim()) return;
                enable2faMutation.mutate(totpCode.trim());
              }}
            >
              <OtpInput
                bind:value={totpCode}
                length={6}
                groupLength={3}
                disabled={enable2faMutation.isPending}
                invalid={hasSecurityError}
                onComplete={(c) => enable2faMutation.mutate(c)}
              />
              <Button
                type="submit"
                size="sm"
                disabled={enable2faMutation.isPending || totpCode.trim().length !== 6}
              >
                {l("safe_security_2fa_enable")}
              </Button>
            </form>
          </div>
        {:else if twoFaQuery.data?.enabled}
          <form
            class="flex flex-wrap items-center gap-3"
            onsubmit={(e) => {
              e.preventDefault();
              if (!totpCode.trim()) return;
              disable2faMutation.mutate(totpCode.trim());
            }}
          >
            <OtpInput
              bind:value={totpCode}
              length={6}
              groupLength={3}
              disabled={disable2faMutation.isPending}
              invalid={hasSecurityError}
              onComplete={(c) => disable2faMutation.mutate(c)}
            />
            <Button
              type="submit"
              variant="outline"
              size="sm"
              disabled={disable2faMutation.isPending || totpCode.trim().length !== 6}
            >
              {l("safe_security_2fa_disable")}
            </Button>
          </form>
        {/if}

      </div>
      {#snippet action()}
        {#if !twoFaQuery.data?.enabled && !totpSetup}
          <Button
            variant="outline"
            size="sm"
            disabled={setup2faMutation.isPending}
            onclick={() => setup2faMutation.mutate()}
          >
            {l("safe_security_2fa_setup")}
          </Button>
        {/if}
      {/snippet}
    </SettingsFieldRow>

    <SettingsFieldRow label={l("safe_security_active_sessions")}>
      <div class="grid gap-1.5">
        {#each sessionsQuery.data ?? [] as s (s.id)}
          <div class="flex flex-wrap items-center justify-between gap-2 rounded border border-border/70 px-2.5 py-1.5 text-xs">
            <div class="flex flex-wrap items-center gap-2">
              <code dir="ltr" class="font-mono text-[11px] text-foreground">{s.id.slice(0, 8)}</code>
              {#if s.is_current}
                <Badge variant="default">{l("safe_security_current_session")}</Badge>
              {/if}
              <span dir="ltr" class="text-[11px] text-muted-foreground">{s.created_at.slice(0, 16).replace("T", " ")}</span>
            </div>
            {#if !s.is_current}
              <Button
                variant="ghost"
                size="sm"
                disabled={revokeSessionMutation.isPending}
                onclick={() => revokeSessionMutation.mutate(s.id)}
              >
                {l("safe_security_revoke_session")}
              </Button>
            {/if}
          </div>
        {/each}
      </div>
      {#snippet action()}
        {#if (sessionsQuery.data?.length ?? 0) > 1}
          <Button
            variant="outline"
            size="sm"
            disabled={revokeOtherSessionsMutation.isPending}
            onclick={() => revokeOtherSessionsMutation.mutate()}
          >
            {l("safe_security_revoke_others")}
          </Button>
        {/if}
      {/snippet}
    </SettingsFieldRow>
  </SettingsSection>
</div>
