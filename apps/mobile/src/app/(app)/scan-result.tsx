import { useRouter } from "expo-router";
import React from "react";
import { ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { LoadingIndicator } from "@/components/ui/loading-indicator";
import { Text } from "@/components/ui/text";
import { useLatestScanResult } from "@/hooks/queries";
import { useI18n } from "@/lib/i18n";

export default function ScanResultScreen() {
  const { isArabic, t } = useI18n();
  const router = useRouter();
  const scan = useLatestScanResult();

  if (!scan) {
    return (
      <View
        className="flex-1 bg-background"
        style={{ direction: isArabic ? "rtl" : "ltr" }}
      >
        <Header title={t("safe_result_title")} showBack />
        <View className="flex-1 items-center justify-center px-6">
          <Text className="text-sm text-muted-foreground text-center">
            {t("safe_result_no_findings")}
          </Text>
        </View>
      </View>
    );
  }

  const effectiveVerdict =
    scan.remote?.verdict === "high_risk" || scan.local.verdict === "high_risk"
      ? "high_risk"
      : scan.remote?.verdict === "suspicious" ||
          scan.local.verdict === "suspicious"
        ? "suspicious"
        : "safe";

  const riskScore =
    typeof scan.remote?.risk_score === "number"
      ? Math.max(scan.remote.risk_score, scan.local.risk_score)
      : scan.local.risk_score;

  const badgeVariant =
    effectiveVerdict === "high_risk"
      ? "destructive"
      : effectiveVerdict === "suspicious"
        ? "warning"
        : "success";

  const verdictLabel =
    effectiveVerdict === "high_risk"
      ? t("safe_result_verdict_high_risk")
      : effectiveVerdict === "suspicious"
        ? t("safe_result_verdict_suspicious")
        : t("safe_result_verdict_safe");

  const verdictSummary =
    effectiveVerdict === "high_risk"
      ? t("safe_alerts_high_risk")
      : effectiveVerdict === "suspicious"
        ? t("safe_alerts_suspicious")
        : t("safe_alerts_inconclusive");

  const channelLabel =
    scan.channel === "qr"
      ? t("safe_result_channel_qr")
      : scan.channel === "link"
        ? t("safe_result_channel_link")
        : t("safe_result_channel_sms");

  const combinedReasons = Array.from(
    new Set([
      ...scan.local.reasons.map((r) => (isArabic ? r[0] : r[1])),
      ...(scan.remote?.indicators ?? []),
    ]),
  );

  const isHttpUrl = /^https?:\/\/[^\s]+$/i.test(scan.content);

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_result_title")} showBack />

      <ScrollView
        className="flex-1 px-5"
        contentContainerStyle={{ paddingBottom: 48 }}
        contentContainerClassName="w-full max-w-xl self-center gap-4 pt-2"
      >
        {/* Verdict Card */}
        <View className="rounded-2xl bg-surface p-5 gap-3">
          <View className="flex-row items-center justify-between">
            <Badge variant={badgeVariant}>{verdictLabel}</Badge>
            <Text className="text-sm font-bold text-foreground">
              {riskScore}/100
            </Text>
          </View>

          <Text className="text-lg font-semibold text-foreground leading-7">
            {verdictSummary}
          </Text>

          {scan.isAnalyzingRemote ? (
            <View className="flex-row items-center gap-2 pt-1">
              <LoadingIndicator size="sm" />
              <Text className="text-xs text-muted-foreground">
                {t("safe_scanner_analyzing")}
              </Text>
            </View>
          ) : null}
        </View>

        {/* Inspected Content */}
        <View className="rounded-2xl bg-surface p-4 gap-2">
          <View className="flex-row items-center justify-between">
            <Text className="text-xs font-semibold text-muted-foreground">
              {t("safe_result_content")}
            </Text>
            <Badge variant="secondary">{channelLabel}</Badge>
          </View>
          <Text selectable className="text-sm text-foreground leading-6">
            {scan.content}
          </Text>
          {scan.qrMeta?.kind === "wifi" ? (
            <Text className="text-xs text-muted-foreground">
              Wi-Fi: {scan.qrMeta.ssid} ({scan.qrMeta.security})
            </Text>
          ) : scan.qrMeta?.kind === "otpauth" ? (
            <Text className="text-xs text-muted-foreground">
              2FA: {scan.qrMeta.issuer}
              {scan.qrMeta.account ? ` · ${scan.qrMeta.account}` : ""}
            </Text>
          ) : scan.qrMeta?.kind === "device_action" ||
            scan.qrMeta?.kind === "payment" ? (
            <Text className="text-xs text-muted-foreground">
              {scan.qrMeta.scheme}:
            </Text>
          ) : null}
        </View>

        {/* Detected Signals */}
        <View className="rounded-2xl bg-surface p-4 gap-2.5">
          <Text className="text-xs font-semibold text-muted-foreground">
            {t("safe_result_findings")}
          </Text>
          {combinedReasons.length === 0 ? (
            <Text className="text-sm text-foreground">
              {t("safe_result_no_findings")}
            </Text>
          ) : (
            combinedReasons.map((reason, idx) => (
              <Text key={idx} className="text-sm text-foreground leading-6">
                • {reason}
              </Text>
            ))
          )}
        </View>

        {/* Actions */}
        <View className="gap-2.5 pt-1">
          {isHttpUrl && effectiveVerdict !== "high_risk" ? (
            <Button
              size="lg"
              onPress={() =>
                router.push({
                  pathname: "/(app)/webviewer",
                  params: {
                    url: scan.content,
                    title: t("safe_result_open_safe"),
                  },
                } as never)
              }
            >
              <Text className="text-base font-semibold text-primary-foreground">
                {t("safe_result_open_safe")}
              </Text>
            </Button>
          ) : null}

          <Button variant="secondary" size="lg" onPress={() => router.back()}>
            <Text className="text-base font-semibold text-foreground">
              {t("safe_alerts_new_check")}
            </Text>
          </Button>
        </View>
      </ScrollView>
    </View>
  );
}
