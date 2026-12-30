import { useRouter } from "expo-router";
import React, { useState } from "react";
import { Linking, ScrollView, View } from "react-native";
import { HoldToDismissButton } from "@/components/HoldToDismissButton";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { LoadingIndicator } from "@/components/ui/loading-indicator";
import { Text } from "@/components/ui/text";
import { useLatestScanResult } from "@/hooks/queries";
import { useI18n } from "@/lib/i18n";
import { useProfileSettings } from "@/lib/settings/profile-settings";

export default function ScanResultScreen() {
  const { isArabic, t } = useI18n();
  const router = useRouter();
  const scan = useLatestScanResult();
  const { settings } = useProfileSettings();
  const [dismissedWarning, setDismissedWarning] = useState(false);

  if (!scan) {
    return (
      <View
        className="flex-1 bg-background"
        style={{ direction: isArabic ? "rtl" : "ltr" }}
      >
        <Header title={t("safe_result_title")} showBack />
        <View className="flex-1 items-center justify-center px-6">
          <Text className="text-base text-muted-foreground text-center">
            {t("safe_result_no_findings")}
          </Text>
        </View>
      </View>
    );
  }

  const isHttpUrl = /^https?:\/\/[^\s]+$/i.test(scan.content);
  const redirectHost = (() => {
    if (!scan.redirectedTo) return null;
    try {
      return new URL(scan.redirectedTo).hostname.toLowerCase();
    } catch {
      return null;
    }
  })();
  const originalHost = scan.local.hosts[0]?.toLowerCase() ?? null;
  const hasCrossDomainRedirect = Boolean(
    redirectHost && originalHost && redirectHost !== originalHost,
  );

  const riskScore = Math.max(
    scan.remote?.risk_score ?? 0,
    scan.local.risk_score,
    scan.behavioral.score,
    hasCrossDomainRedirect ? 45 : 0,
  );

  const unverifiedOffline =
    !scan.isAnalyzingRemote && scan.remoteError && !scan.remote;

  const effectiveVerdict =
    scan.remote?.verdict === "high_risk" ||
    scan.local.verdict === "high_risk" ||
    riskScore >= 70
      ? "high_risk"
      : scan.remote?.verdict === "suspicious" ||
          scan.local.verdict === "suspicious" ||
          riskScore >= 30 ||
          (unverifiedOffline && isHttpUrl)
        ? "suspicious"
        : "safe";

  const badgeVariant =
    effectiveVerdict === "high_risk"
      ? "destructive"
      : effectiveVerdict === "suspicious"
        ? "warning"
        : "success";

  const verdictLabel =
    unverifiedOffline && effectiveVerdict !== "high_risk"
      ? t("safe_result_offline_badge")
      : effectiveVerdict === "high_risk"
        ? t("safe_result_verdict_high_risk")
        : effectiveVerdict === "suspicious"
          ? t("safe_result_verdict_suspicious")
          : t("safe_result_verdict_safe");

  const verdictSummary =
    effectiveVerdict === "high_risk"
      ? t("safe_alerts_high_risk")
      : unverifiedOffline
        ? isHttpUrl
          ? t("safe_result_offline_link_summary")
          : t("safe_result_offline_msg_summary")
        : effectiveVerdict === "suspicious"
          ? t("safe_alerts_suspicious")
          : t("safe_result_safe_summary");

  const recommendedActionLabel =
    effectiveVerdict === "high_risk"
      ? t("safe_result_action_block")
      : unverifiedOffline && isHttpUrl
        ? t("safe_result_action_verify_online")
        : effectiveVerdict === "suspicious"
          ? t("safe_result_action_caution")
          : t("safe_result_action_allow");

  const isHttps = /^https:\/\//i.test(scan.content);

  const combinedReasons = Array.from(
    new Set([
      ...scan.local.reasons.map((r) => (isArabic ? r[0] : r[1])),
      ...scan.behavioral.signals.map((s) => (isArabic ? s.titleAr : s.titleEn)),
      ...(hasCrossDomainRedirect
        ? [`${t("safe_result_redirect_mismatch")}: ${redirectHost}`]
        : []),
      ...(scan.remote?.indicators ?? []),
      ...(scan.remote?.limitations ?? []),
    ]),
  );

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_result_title")} showBack />

      <ScrollView
        className="flex-1 px-5"
        contentContainerStyle={{ paddingBottom: 48 }}
        contentContainerClassName="w-full max-w-xl self-center gap-5 pt-4"
      >
        {/* Verdict */}
        <View className="rounded-2xl bg-surface p-5 gap-3">
          <View className="flex-row items-center justify-between">
            <Badge variant={badgeVariant}>{verdictLabel}</Badge>
            <Text className="text-base font-bold text-foreground">
              {riskScore}/100
            </Text>
          </View>

          <Text className="text-xl font-bold text-foreground leading-8">
            {verdictSummary}
          </Text>

          {scan.isAnalyzingRemote ? (
            <View className="flex-row items-center gap-2 pt-1">
              <LoadingIndicator size="sm" />
              <Text className="text-sm text-muted-foreground">
                {t("safe_scanner_analyzing")}
              </Text>
            </View>
          ) : null}
        </View>

        {/* Content */}
        <View className="rounded-2xl bg-surface p-5 gap-2">
          <Text selectable className="text-base text-foreground leading-7">
            {scan.behavioral.highlights.length > 0
              ? scan.behavioral.highlights.map((seg, idx) => (
                  <Text
                    key={idx}
                    className={
                      seg.danger
                        ? "font-bold text-error underline"
                        : "text-foreground"
                    }
                  >
                    {seg.text}
                  </Text>
                ))
              : scan.content}
          </Text>
        </View>

        {/* Key Details */}
        <View className="rounded-2xl bg-surface p-5 gap-3">
          {scan.local.hosts.length > 0 ? (
            <View className="flex-row items-center justify-between gap-3">
              <Text className="text-sm text-muted-foreground">
                {t("safe_result_domain_label")}
              </Text>
              <Text className="text-base font-semibold text-foreground">
                {scan.local.hosts[0]}
              </Text>
            </View>
          ) : null}

          {isHttpUrl ? (
            <View className="flex-row items-center justify-between gap-3">
              <Text className="text-sm text-muted-foreground">
                {t("safe_result_protocol_label")}
              </Text>
              <Text className="text-base font-medium text-foreground">
                {isHttps
                  ? t("safe_result_protocol_https")
                  : t("safe_result_protocol_http")}
              </Text>
            </View>
          ) : null}

          <View className="flex-row items-center justify-between gap-3">
            <Text className="text-sm text-muted-foreground">
              {t("safe_result_cloud_label")}
            </Text>
            <Text className="text-base font-medium text-foreground">
              {scan.isAnalyzingRemote
                ? t("safe_scanner_analyzing")
                : scan.remote
                  ? t("safe_result_cloud_done")
                  : t("safe_result_cloud_failed")}
            </Text>
          </View>

          <View className="flex-row items-center justify-between gap-3">
            <Text className="text-sm text-muted-foreground">
              {t("safe_result_action_label")}
            </Text>
            <Text className="text-base font-semibold text-foreground">
              {recommendedActionLabel}
            </Text>
          </View>
        </View>

        {/* Signals (only shown when findings exist) */}
        {combinedReasons.length > 0 ? (
          <View className="rounded-2xl bg-surface p-5 gap-2.5">
            <Text className="text-sm font-semibold text-muted-foreground">
              {t("safe_result_findings")}
            </Text>
            {combinedReasons.map((reason, idx) => (
              <Text key={idx} className="text-base text-foreground leading-7">
                • {reason}
              </Text>
            ))}
          </View>
        ) : null}

        {/* Actions */}
        <View className="gap-3 pt-1">
          {effectiveVerdict === "high_risk" &&
          settings.guardianContact.trim() ? (
            <Button
              size="lg"
              variant="secondary"
              onPress={() => {
                const body = encodeURIComponent(
                  `${t("safe_app_name")}: ${verdictSummary} (${riskScore}/100)`,
                );
                void Linking.openURL(
                  `sms:${settings.guardianContact.trim()}?body=${body}`,
                );
              }}
            >
              <Text className="text-base font-semibold text-foreground">
                {t("safe_elder_notify_guardian")}
              </Text>
            </Button>
          ) : null}

          {effectiveVerdict === "high_risk" && !dismissedWarning ? (
            <HoldToDismissButton
              label={t("safe_result_hold_dismiss")}
              holdingLabel={t("safe_result_hold_dismiss")}
              onComplete={() => setDismissedWarning(true)}
            />
          ) : null}

          {isHttpUrl &&
          (effectiveVerdict !== "high_risk" || dismissedWarning) ? (
            <Button
              size="lg"
              onPress={() =>
                router.push({
                  pathname: "/(app)/webviewer",
                  params: {
                    url: scan.content,
                    title: t("safe_home_protected_browser"),
                  },
                } as never)
              }
            >
              <Text className="text-base font-semibold text-primary-foreground">
                {t("safe_result_open_safe")}
              </Text>
            </Button>
          ) : null}

          <Button size="lg" variant="secondary" onPress={() => router.back()}>
            <Text className="text-base font-semibold text-foreground">
              {t("safe_alerts_new_check")}
            </Text>
          </Button>
        </View>
      </ScrollView>
    </View>
  );
}
