<script lang="ts">
import { Button } from "@safe/ui/button";
import * as Dialog from "@safe/ui/dialog";
import { Label } from "@safe/ui/label";
import { OtpInput } from "@safe/ui/otp-input";
import { l } from "#lib/i18n.svelte";

let {
  open = $bindable(false),
  code = $bindable(""),
  title = l("safe_security_2fa_title"),
  description = l("safe_security_2fa_required_hint"),
  codeLabel = l("safe_security_2fa_code"),
  verifying = false,
  error = "",
  submitLabel = l("safe_auth_verify_signin"),
  submittingLabel = l("safe_console_connecting"),
  onVerify,
}: {
  open: boolean;
  code: string;
  title?: string;
  description?: string;
  codeLabel?: string;
  verifying?: boolean;
  error?: string;
  submitLabel?: string;
  submittingLabel?: string;
  onVerify: () => void;
} = $props();
</script>

<Dialog.Root bind:open>
  <Dialog.Content class="max-w-sm">
    <Dialog.Header>
      <Dialog.Title>{title}</Dialog.Title>
      <Dialog.Description>{description}</Dialog.Description>
    </Dialog.Header>

    <form
      class="grid gap-4 py-1"
      onsubmit={(e) => {
        e.preventDefault();
        if (code.trim().length < 6) return;
        onVerify();
      }}
    >
      <div class="grid justify-items-center gap-2">
        <Label class="text-xs">{codeLabel}</Label>
        <OtpInput
          bind:value={code}
          length={6}
          groupLength={3}
          autofocus
          invalid={Boolean(error)}
          disabled={verifying}
          onComplete={() => {
            if (!verifying) onVerify();
          }}
          onSubmit={() => {
            if (!verifying && code.trim().length >= 6) onVerify();
          }}
        />
      </div>

      {#if error}
        <p class="text-center text-xs text-error" role="alert">{error}</p>
      {/if}

      <Button type="submit" class="w-full" disabled={verifying || code.trim().length < 6}>
        {verifying ? submittingLabel : submitLabel}
      </Button>
    </form>
  </Dialog.Content>
</Dialog.Root>
