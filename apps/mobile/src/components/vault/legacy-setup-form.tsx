import React, { useMemo } from "react";
import { Pressable, View } from "react-native";
import { z } from "zod";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Text } from "@/components/ui/text";
import { useZodForm } from "@/hooks/use-form-validation";
import { useTheme } from "@/hooks/use-theme";
import type { LegacyMode, LegacyPlanResponse } from "@/lib/api/legacy";
import { useI18n } from "@/lib/i18n";
import { isValidMqk1PublicKeyHex } from "@/lib/vault/mqk1";

export function LegacySetupForm({
  mode,
  setMode,
  heirName,
  setHeirName,
  heirEmail,
  setHeirEmail,
  coHeirName,
  setCoHeirName,
  coHeirEmail,
  setCoHeirEmail,
  heirKemPublicHex,
  setHeirKemPublicHex,
  coHeirKemPublicHex,
  setCoHeirKemPublicHex,
  onCopyMyMqk1,
  plan,
  isLoadingPlan,
  isSaving,
  hasBundle,
  onCreatePlan,
  onRevokePlan,
  onRejectRequest,
  onOpenBundleSheet,
}: {
  mode: LegacyMode;
  setMode: (mode: LegacyMode) => void;
  heirName: string;
  setHeirName: (v: string) => void;
  heirEmail: string;
  setHeirEmail: (v: string) => void;
  coHeirName: string;
  setCoHeirName: (v: string) => void;
  coHeirEmail: string;
  setCoHeirEmail: (v: string) => void;
  heirKemPublicHex: string;
  setHeirKemPublicHex: (v: string) => void;
  coHeirKemPublicHex: string;
  setCoHeirKemPublicHex: (v: string) => void;
  onCopyMyMqk1: () => void;
  plan: LegacyPlanResponse | null;
  isLoadingPlan: boolean;
  isSaving: boolean;
  hasBundle: boolean;
  onCreatePlan: () => void;
  onRevokePlan: (planId: string) => void;
  onRejectRequest: (requestId: string) => void;
  onOpenBundleSheet: () => void;
}) {
  const { isArabic, t } = useI18n();
  const theme = useTheme();

  const modes: { id: LegacyMode; label: string }[] = [
    { id: "single_paper", label: t("safe_legacy_mode_paper") },
    { id: "dual_heir", label: t("safe_legacy_mode_dual") },
    {
      id: "heir_kem_2of3",
      label: isArabic
        ? "وراثة مشفّرة بمفاتيح الوريث (MQK1 2-of-3)"
        : "Encrypted Heir Keys (MQK1 2-of-3)",
    },
  ];

  const schema = useMemo(() => {
    const mqk1InvalidMessage = isArabic
      ? "مفتاح MQK1 العام غير صالح: يجب أن يبدأ بـ 4d514b31 وأن يكون بطول 2444 أو 3212 حرفًا hex."
      : "Invalid MQK1 public key: expected 4d514b31 prefix and 2444 or 3212 hex characters.";
    const optionalMqk1 = z
      .string()
      .trim()
      .refine((value) => value === "" || isValidMqk1PublicKeyHex(value), {
        message: mqk1InvalidMessage,
      });
    const requiredMqk1 = z
      .string()
      .trim()
      .min(
        1,
        isArabic
          ? "مفتاح MQK1 العام للوريث مطلوب (hex)."
          : "Heir MQK1 public key (hex) is required.",
      )
      .refine((value) => isValidMqk1PublicKeyHex(value), {
        message: mqk1InvalidMessage,
      });
    return z.object({
      heirName: z.string().trim().min(2, t("safe_legacy_missing_heir")),
      heirEmail: z.string().trim().email(t("safe_legacy_missing_heir")),
      coHeirName:
        mode === "dual_heir"
          ? z.string().trim().min(2, t("safe_legacy_missing_co_heir"))
          : z.string(),
      coHeirEmail:
        mode === "dual_heir"
          ? z.string().trim().email(t("safe_legacy_missing_co_heir"))
          : z.string(),
      heirKemPublicHex: mode === "heir_kem_2of3" ? requiredMqk1 : optionalMqk1,
      coHeirKemPublicHex: optionalMqk1,
    });
  }, [isArabic, mode, t]);

  const form = useZodForm({
    schema,
    initialValues: {
      heirName,
      heirEmail,
      coHeirName,
      coHeirEmail,
      heirKemPublicHex,
      coHeirKemPublicHex,
    },
  });

  const handleHeirName = (v: string) => {
    form.setValue("heirName", v);
    setHeirName(v);
  };
  const handleHeirEmail = (v: string) => {
    form.setValue("heirEmail", v);
    setHeirEmail(v);
  };
  const handleCoHeirName = (v: string) => {
    form.setValue("coHeirName", v);
    setCoHeirName(v);
  };
  const handleCoHeirEmail = (v: string) => {
    form.setValue("coHeirEmail", v);
    setCoHeirEmail(v);
  };
  const handleHeirKem = (v: string) => {
    form.setValue("heirKemPublicHex", v);
    setHeirKemPublicHex(v);
  };
  const handleCoHeirKem = (v: string) => {
    form.setValue("coHeirKemPublicHex", v);
    setCoHeirKemPublicHex(v);
  };

  function submit() {
    if (!form.validateAll()) return;
    onCreatePlan();
  }

  return (
    <View className="gap-5">
      {plan?.pending_requests.map((req) => (
        <View
          key={req.id}
          className="rounded-2xl bg-surface p-4 gap-3 border border-destructive/40"
        >
          <View className="flex-row items-center justify-between">
            <Text className="text-sm font-semibold text-foreground">
              {t("safe_legacy_pending_alert")}
            </Text>
            <Badge variant="destructive">{req.heir_email}</Badge>
          </View>
          <Button
            variant="destructive"
            size="lg"
            onPress={() => onRejectRequest(req.id)}
          >
            <Text className="text-base font-semibold text-destructive-foreground">
              {t("safe_legacy_reject_btn")}
            </Text>
          </Button>
        </View>
      ))}

      {isLoadingPlan ? (
        <View className="rounded-2xl bg-surface p-5 items-center">
          <Text className="text-sm text-muted-foreground">
            {t("common_loading")}
          </Text>
        </View>
      ) : plan ? (
        <View className="rounded-2xl bg-surface p-5 gap-3.5">
          <View className="flex-row items-center justify-between gap-2">
            <Text className="text-lg font-bold text-foreground">
              {t("safe_legacy_active_plan")}
            </Text>
            <View className="flex-row items-center gap-1.5">
              <Badge variant="success">{plan.status}</Badge>
              <Badge variant="secondary">v{plan.key_version}</Badge>
            </View>
          </View>

          <Text className="text-sm text-muted-foreground">
            {modes.find((m) => m.id === plan.mode)?.label ?? plan.mode} ·{" "}
            {plan.silence_days}d / {plan.grace_hours}h
          </Text>

          <View className="divide-y divide-border/30">
            {plan.heirs.map((h) => (
              <View
                key={h.id}
                className="flex-row items-center justify-between py-2.5"
              >
                <View className="gap-0.5">
                  <Text className="text-base font-medium text-foreground">
                    {h.name}
                  </Text>
                  <Text className="text-xs text-muted-foreground">
                    {h.email}
                  </Text>
                </View>
                <Badge variant="outline">{h.role}</Badge>
              </View>
            ))}
          </View>

          <Button
            variant="destructive"
            size="lg"
            onPress={() => onRevokePlan(plan.id)}
          >
            <Text className="text-base font-semibold text-destructive-foreground">
              {t("safe_legacy_revoke_btn")}
            </Text>
          </Button>
        </View>
      ) : null}

      {hasBundle ? (
        <Button size="lg" variant="secondary" onPress={onOpenBundleSheet}>
          <Text className="text-base font-semibold text-foreground">
            {t("safe_legacy_show_bundle")}
          </Text>
        </Button>
      ) : null}

      <View className="gap-2.5">
        {modes.map((m) => {
          const selected = mode === m.id;
          return (
            <Pressable
              key={m.id}
              onPress={() => setMode(m.id)}
              className={`rounded-2xl px-4 py-3.5 flex-row items-center justify-between ${
                selected ? "bg-surface border border-primary/50" : "bg-surface"
              }`}
            >
              <Text className="text-sm font-medium text-foreground flex-1 pe-2">
                {m.label}
              </Text>
              <View
                className="h-4 w-4 rounded-full border-2 items-center justify-center"
                style={{
                  borderColor: selected ? theme.primary : theme.border,
                }}
              >
                {selected ? (
                  <View
                    className="h-2 w-2 rounded-full"
                    style={{ backgroundColor: theme.primary }}
                  />
                ) : null}
              </View>
            </Pressable>
          );
        })}
      </View>

      <Input
        label={t("safe_legacy_heir_name")}
        placeholder={t("safe_legacy_heir_name")}
        value={heirName}
        onChangeText={handleHeirName}
        onBlur={() => form.markTouched("heirName")}
        error={form.touched.heirName ? form.errors.heirName : undefined}
      />

      <Input
        label={t("safe_legacy_heir_email")}
        placeholder="heir@example.com"
        autoCapitalize="none"
        keyboardType="email-address"
        inputDirection="ltr"
        value={heirEmail}
        onChangeText={handleHeirEmail}
        onBlur={() => form.markTouched("heirEmail")}
        error={form.touched.heirEmail ? form.errors.heirEmail : undefined}
      />

      {mode === "dual_heir" ? (
        <>
          <Input
            label={t("safe_legacy_co_heir_name")}
            placeholder={t("safe_legacy_co_heir_name")}
            value={coHeirName}
            onChangeText={handleCoHeirName}
            onBlur={() => form.markTouched("coHeirName")}
            error={form.touched.coHeirName ? form.errors.coHeirName : undefined}
          />
          <Input
            label={t("safe_legacy_co_heir_email")}
            placeholder="guardian@example.com"
            autoCapitalize="none"
            keyboardType="email-address"
            inputDirection="ltr"
            value={coHeirEmail}
            onChangeText={handleCoHeirEmail}
            onBlur={() => form.markTouched("coHeirEmail")}
            error={
              form.touched.coHeirEmail ? form.errors.coHeirEmail : undefined
            }
          />
        </>
      ) : null}

      <Button variant="outline" size="lg" onPress={onCopyMyMqk1}>
        <Text className="text-base font-semibold text-foreground">
          {isArabic ? "نسخ مفتاحي العام MQK1" : "Copy My MQK1 Public Key"}
        </Text>
      </Button>

      <Input
        label={
          mode === "heir_kem_2of3"
            ? isArabic
              ? "مفتاح MQK1 العام للوريث (مطلوب)"
              : "Heir MQK1 public key (required)"
            : isArabic
              ? "مفتاح MQK1 العام للوريث (اختياري)"
              : "Heir MQK1 public key (optional)"
        }
        placeholder="4d514b31..."
        autoCapitalize="none"
        inputDirection="ltr"
        value={heirKemPublicHex}
        onChangeText={handleHeirKem}
        onBlur={() => form.markTouched("heirKemPublicHex")}
        error={
          form.touched.heirKemPublicHex
            ? form.errors.heirKemPublicHex
            : undefined
        }
      />

      {mode === "heir_kem_2of3" || mode === "dual_heir" ? (
        <Input
          label={
            isArabic
              ? "مفتاح MQK1 العام للوصي المشارك (اختياري)"
              : "Co-heir MQK1 public key (optional)"
          }
          placeholder="4d514b31..."
          autoCapitalize="none"
          inputDirection="ltr"
          value={coHeirKemPublicHex}
          onChangeText={handleCoHeirKem}
          onBlur={() => form.markTouched("coHeirKemPublicHex")}
          error={
            form.touched.coHeirKemPublicHex
              ? form.errors.coHeirKemPublicHex
              : undefined
          }
        />
      ) : null}

      <Button size="lg" disabled={isSaving} onPress={submit} className="mt-1">
        <Text className="text-base font-semibold text-primary-foreground">
          {t("safe_legacy_create_btn")}
        </Text>
      </Button>
    </View>
  );
}
