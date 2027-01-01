<script lang="ts">
import { Button } from "@safe/ui/button";
import { Input } from "@safe/ui/input";
import { Label } from "@safe/ui/label";
import * as Select from "@safe/ui/select";
import { COUNTRIES } from "#lib/features/auth/device-locale";
import { l, localeState } from "#lib/i18n.svelte";

const ar = $derived(localeState.locale === "ar");

let {
  organizationName = $bindable(""),
  institutionType = $bindable("enterprise"),
  organizationSize = $bindable("11-50"),
  teamMode = $bindable<"red" | "blue">("blue"),
  countryCode = $bindable("SA"),
  countryName = $bindable("Saudi Arabia"),
  regionName = $bindable(""),
  city = $bindable(""),
  onNext,
  onGoToLogin,
}: {
  organizationName: string;
  institutionType: string;
  organizationSize: string;
  teamMode?: "red" | "blue";
  countryCode: string;
  countryName: string;
  regionName: string;
  city: string;
  onNext: () => void;
  onGoToLogin: () => void;
} = $props();

const institutionTypes = $derived([
  { value: "enterprise", label: l("safe_onboarding_type_enterprise") },
  { value: "government", label: l("safe_onboarding_type_government") },
  { value: "finance", label: l("safe_onboarding_type_finance") },
  { value: "healthcare", label: l("safe_onboarding_type_healthcare") },
  { value: "education", label: l("safe_onboarding_type_education") },
]);

const sizes = ["1-10", "11-50", "51-250", "251-1000", "1000+"] as const;
</script>

<form
  class="grid gap-3.5"
  onsubmit={(e) => {
    e.preventDefault();
    onNext();
  }}
>
  <div class="grid gap-1">
    <Label for="ob-org" class="text-xs">{l("safe_onboarding_org_name")}</Label>
    <Input id="ob-org" bind:value={organizationName} required />
  </div>

  <div class="grid gap-3 sm:grid-cols-2">
    <div class="grid gap-1">
      <Label class="text-xs">{l("safe_onboarding_institution_type")}</Label>
      <Select.Root
        type="single"
        value={institutionType}
        onValueChange={(v) => {
          if (v) institutionType = v;
        }}
      >
        <Select.Trigger class="w-full text-xs">
          <span>{institutionTypes.find((t) => t.value === institutionType)?.label}</span>
        </Select.Trigger>
        <Select.Content>
          {#each institutionTypes as item}
            <Select.Item value={item.value}>{item.label}</Select.Item>
          {/each}
        </Select.Content>
      </Select.Root>
    </div>
    <div class="grid gap-1">
      <Label class="text-xs">{l("safe_onboarding_org_size")}</Label>
      <Select.Root
        type="single"
        value={organizationSize}
        onValueChange={(v) => {
          if (v) organizationSize = v;
        }}
      >
        <Select.Trigger class="w-full text-xs">
          <span>{organizationSize}</span>
        </Select.Trigger>
        <Select.Content>
          {#each sizes as s}
            <Select.Item value={s}>{s}</Select.Item>
          {/each}
        </Select.Content>
      </Select.Root>
    </div>
  </div>

  <div class="grid gap-3 sm:grid-cols-3">
    <div class="grid gap-1">
      <Label class="text-xs">{l("safe_onboarding_country")}</Label>
      <Select.Root
        type="single"
        value={countryCode}
        onValueChange={(v) => {
          if (v) {
            countryCode = v;
            countryName = COUNTRIES.find((c) => c.code === v)?.name ?? v;
          }
        }}
      >
        <Select.Trigger class="w-full text-xs">
          <span>{COUNTRIES.find((c) => c.code === countryCode)?.name ?? countryCode}</span>
        </Select.Trigger>
        <Select.Content>
          {#each COUNTRIES as c}
            <Select.Item value={c.code}>{c.name}</Select.Item>
          {/each}
        </Select.Content>
      </Select.Root>
    </div>
    <div class="grid gap-1">
      <Label for="ob-region" class="text-xs">{l("safe_onboarding_region")}</Label>
      <Input id="ob-region" bind:value={regionName} required />
    </div>
    <div class="grid gap-1">
      <Label for="ob-city" class="text-xs">{l("safe_onboarding_city")}</Label>
      <Input id="ob-city" bind:value={city} required />
    </div>
  </div>

  <div class="grid gap-1">
    <Label class="text-xs">{ar ? "وضع التشغيل" : "Operational Mode"}</Label>
    <div class="grid grid-cols-2 gap-2">
      <button
        type="button"
        onclick={() => (teamMode = "blue")}
        class={[
          "rounded-md border px-3 py-2 text-start text-xs transition-colors",
          teamMode === "blue"
            ? "border-primary bg-primary/10 font-semibold text-foreground"
            : "border-border bg-card text-muted-foreground hover:text-foreground",
        ]}
      >
        {ar ? "الفريق الأزرق (الدفاع والرقابة)" : "Blue Team (Defense SOC)"}
      </button>
      <button
        type="button"
        onclick={() => (teamMode = "red")}
        class={[
          "rounded-md border px-3 py-2 text-start text-xs transition-colors",
          teamMode === "red"
            ? "border-primary bg-primary/10 font-semibold text-foreground"
            : "border-border bg-card text-muted-foreground hover:text-foreground",
        ]}
      >
        {ar ? "الفريق الأحمر (المحاكاة والاختبار)" : "Red Team (Adversarial)"}
      </button>
    </div>
  </div>

  <div class="flex items-center justify-between gap-3 pt-2">
    <Button type="button" variant="ghost" size="sm" onclick={onGoToLogin}>
      {l("safe_onboarding_login_tab")}
    </Button>
    <Button type="submit" disabled={!organizationName.trim()}>
      {l("safe_onboarding_next")}
    </Button>
  </div>
</form>
