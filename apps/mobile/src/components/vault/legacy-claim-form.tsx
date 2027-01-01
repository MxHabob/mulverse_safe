import React, { useMemo } from "react";
import { View } from "react-native";
import { z } from "zod";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Text } from "@/components/ui/text";
import { useZodForm } from "@/hooks/use-form-validation";
import type {
  ClaimedLegacyPayload,
  GeneratedLegacyBundle,
  LegacyRecoveryBundle,
} from "@/hooks/queries/use-digital-legacy";
import type { HeirGrantSummaryResponse } from "@/lib/api/legacy";
import { useI18n } from "@/lib/i18n";

export function LegacyClaimForm({
  grants,
  shareInputOne,
  setShareInputOne,
  shareInputTwo,
  setShareInputTwo,
  generatedBundle,
  claimedPayload,
  hasUnlockedExport,
  onRequestUnlock,
  onClaimApprovedPackage,
  onCombineOffline,
  onOpenUnlockedSheet,
}: {
  grants: HeirGrantSummaryResponse[];
  shareInputOne: string;
  setShareInputOne: (v: string) => void;
  shareInputTwo: string;
  setShareInputTwo: (v: string) => void;
  generatedBundle: GeneratedLegacyBundle | null;
  claimedPayload: ClaimedLegacyPayload | null;
  hasUnlockedExport: boolean;
  onRequestUnlock: (planId: string) => void;
  onClaimApprovedPackage: (planId: string) => void;
  onCombineOffline: (target: LegacyRecoveryBundle) => void;
  onOpenUnlockedSheet: () => void;
}) {
  const { t } = useI18n();

  const schema = useMemo(
    () =>
      z.object({
        shareOne: z.string().trim().min(6, t("safe_legacy_share_one_ph")),
        shareTwo: z.string().trim().min(6, t("safe_legacy_share_two_ph")),
      }),
    [t],
  );

  const form = useZodForm({
    schema,
    initialValues: { shareOne: shareInputOne, shareTwo: shareInputTwo },
  });

  const recoveryTarget: LegacyRecoveryBundle | null =
    claimedPayload ?? generatedBundle;

  function submitCombine() {
    if (!recoveryTarget || !form.validateAll()) return;
    onCombineOffline(recoveryTarget);
  }

  return (
    <View className="gap-5">
      {grants.length === 0 ? (
        <View className="rounded-2xl bg-surface p-5 items-center">
          <Text className="text-sm text-muted-foreground text-center">
            {t("safe_legacy_no_grants")}
          </Text>
        </View>
      ) : (
        grants.map((g) => (
          <View key={g.plan_id} className="rounded-2xl bg-surface p-4 gap-3">
            <View className="flex-row items-center justify-between">
              <Text className="text-sm font-semibold text-foreground">
                {g.owner_email}
              </Text>
              <Badge variant="secondary">#{g.share_index}</Badge>
            </View>
            <Button
              variant="secondary"
              size="lg"
              onPress={() => onRequestUnlock(g.plan_id)}
            >
              <Text className="text-base font-semibold text-foreground">
                {t("safe_legacy_request_unlock")}
              </Text>
            </Button>
            <Button
              variant="secondary"
              size="lg"
              onPress={() => onClaimApprovedPackage(g.plan_id)}
            >
              <Text className="text-base font-semibold text-foreground">
                {t("safe_legacy_claim_package")}
              </Text>
            </Button>
          </View>
        ))
      )}

      <Input
        label={t("safe_legacy_share_one_ph")}
        placeholder="MSPQV-SH1-..."
        autoCapitalize="none"
        inputDirection="ltr"
        value={shareInputOne}
        onChangeText={(v) => {
          form.setValue("shareOne", v);
          setShareInputOne(v);
        }}
        onBlur={() => form.markTouched("shareOne")}
        error={form.touched.shareOne ? form.errors.shareOne : undefined}
      />

      <Input
        label={t("safe_legacy_share_two_ph")}
        placeholder="MSPQV-SH1-..."
        autoCapitalize="none"
        inputDirection="ltr"
        value={shareInputTwo}
        onChangeText={(v) => {
          form.setValue("shareTwo", v);
          setShareInputTwo(v);
        }}
        onBlur={() => form.markTouched("shareTwo")}
        error={form.touched.shareTwo ? form.errors.shareTwo : undefined}
      />

      {recoveryTarget ? (
        <Button size="lg" onPress={submitCombine}>
          <Text className="text-base font-semibold text-primary-foreground">
            {t("safe_legacy_combine_btn")}
          </Text>
        </Button>
      ) : null}

      {hasUnlockedExport ? (
        <Button size="lg" variant="secondary" onPress={onOpenUnlockedSheet}>
          <Text className="text-base font-semibold text-foreground">
            {t("safe_legacy_show_bundle")}
          </Text>
        </Button>
      ) : null}
    </View>
  );
}
