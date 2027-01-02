import { useRouter } from "expo-router";
import React, { useState } from "react";
import { Linking, ScrollView, View } from "react-native";
import { HoldToDismissButton } from "@/components/HoldToDismissButton";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { LoadingIndicator } from "@/components/ui/loading-indicator";
import { Text } from "@/components/ui/text";
import {
  useCloudScanConsent,
  useLatestScanResult,
} from "@/hooks/queries/use-home-shield";
import { useI18n } from "@/lib/i18n";
import { getReviewReasonText } from "@/lib/local-review";
import { useProfileSettings } from "@/lib/settings/profile-settings";

export default function ScanResultScreen() {
  const { isArabic, t } = useI18n();
  const router = useRouter();
  const scan = useLatestScanResult();
  const { requestCloudVerification } = useCloudScanConsent();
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

  const riskScore = Math.max(
    scan.remote?.risk_score ?? 0,
    scan.local.risk_score,
    scan.behavioral.score,
  );

  const unverifiedOffline =
    !scan.isAnalyzingRemote && scan.offline && !scan.remote;

  const effectiveVerdict: "high_risk" | "suspicious" | "inconclusive" =
    scan.remote?.verdict === "high_risk" ||
    scan.local.verdict === "high_risk" ||
    riskScore >= 65 ||
    (scan.behavioral.rescueTrigger && riskScore > 0)
      ? "high_risk"
      : scan.remote?.verdict === "suspicious" ||
          scan.local.verdict === "suspicious" ||
          riskScore > 0 ||
          scan.behavioral.rescueTrigger ||
          (unverifiedOffline && isHttpUrl)
        ? "suspicious"
        : "inconclusive";

  const badgeVariant =
    effectiveVerdict === "high_risk"
      ? "destructive"
      : effectiveVerdict === "suspicious"
        ? "warning"
        : "neutral";

  const verdictLabel =
    unverifiedOffline && effectiveVerdict !== "high_risk"
      ? t("safe_result_offline_badge")
      : effectiveVerdict === "high_risk"
        ? t("safe_result_verdict_high_risk")
        : effectiveVerdict === "suspicious"
          ? t("safe_result_verdict_suspicious")
          : t("safe_alerts_inconclusive");

  const verdictSummary =
    effectiveVerdict === "high_risk"
      ? t("safe_alerts_high_risk")
      : unverifiedOffline
        ? isHttpUrl
          ? t("safe_result_offline_link_summary")
          : t("safe_result_offline_msg_summary")
        : effectiveVerdict === "suspicious"
          ? t("safe_alerts_suspicious")
          : t("safe_alerts_inconclusive");

  const recommendedActionLabel =
    effectiveVerdict === "high_risk"
      ? t("safe_result_action_block")
      : unverifiedOffline && isHttpUrl
        ? t("safe_result_action_verify_online")
        : t("safe_result_action_caution");

  const isHttps = /^https:\/\//i.test(scan.content);

  const localIndicatorSet = new Set<string>(scan.local.indicators);
  const remoteReasonTexts = (scan.remote?.indicators ?? [])
    .filter((id) => !localIndicatorSet.has(id))
    .map((id) => getReviewReasonText(id, isArabic))
    .filter((msg): msg is string => Boolean(msg));

  const combinedReasons = Array.from(
    new Set([
      ...scan.local.reasons.map((r) => (isArabic ? r[0] : r[1])),
      ...scan.behavioral.signals.map((s) => (isArabic ? s.titleAr : s.titleEn)),
      ...remoteReasonTexts,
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
                  : scan.offline
                    ? t("safe_result_cloud_failed")
                    : scan.remoteError
                      ? t("common_error")
                      : t("safe_result_cloud_local_only")}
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

        {/* QR Payload Metadata Card */}
        {scan.qrMeta && scan.qrMeta.kind !== "text" ? (
          <View className="rounded-2xl bg-surface p-5 gap-2.5">
            <Text className="text-sm font-semibold text-muted-foreground">
              {t("safe_result_channel_qr")}
            </Text>
            {scan.qrMeta.kind === "otpauth" ? (
              <View className="gap-1">
                <Text className="text-base font-semibold text-foreground">
                  {isArabic
                    ? "إعداد مصادقة ثنائية (OTPAuth)"
                    : "2FA Setup (OTPAuth)"}
                </Text>
                <Text className="text-sm text-muted-foreground">
                  {`${isArabic ? "المُصدر" : "Issuer"}: ${scan.qrMeta.issuer}`}
                </Text>
                {scan.qrMeta.account ? (
                  <Text className="text-sm text-muted-foreground">
                    {`${isArabic ? "الحساب" : "Account"}: ${scan.qrMeta.account}`}
                  </Text>
                ) : null}
              </View>
            ) : scan.qrMeta.kind === "wifi" ? (
              <View className="gap-1">
                <Text className="text-base font-semibold text-foreground">
                  {isArabic ? "شبكة Wi-Fi" : "Wi-Fi Network"}
                </Text>
                <Text className="text-sm text-muted-foreground">
                  {`SSID: ${scan.qrMeta.ssid} (${scan.qrMeta.security})`}
                </Text>
              </View>
            ) : scan.qrMeta.kind === "payment" ? (
              <Text className="text-base font-semibold text-foreground">
                {`${isArabic ? "إجراء دفع" : "Payment action"}: ${scan.qrMeta.scheme.toUpperCase()}`}
              </Text>
            ) : scan.qrMeta.kind === "device_action" ? (
              <Text className="text-base font-semibold text-foreground">
                {`${isArabic ? "إجراء على الجهاز" : "Device action"}: ${scan.qrMeta.scheme}`}
              </Text>
            ) : scan.qrMeta.kind === "url" ? (
              <Text className="text-sm text-muted-foreground">
                {`${t("safe_result_domain_label")}: ${scan.qrMeta.host}`}
              </Text>
            ) : null}
          </View>
        ) : null}

        {/* Behavioral Playbook Match (RAG Case) */}
        {scan.behavioral.ragCase ? (
          <View className="rounded-2xl bg-surface p-5 gap-2">
            <Text className="text-sm font-semibold text-muted-foreground">
              {isArabic
                ? scan.behavioral.ragCase.titleAr
                : scan.behavioral.ragCase.titleEn}
              {` (${scan.behavioral.ragCase.similarity}%)`}
            </Text>
            <Text className="text-base text-foreground leading-7">
              {isArabic
                ? scan.behavioral.ragCase.tacticAr
                : scan.behavioral.ragCase.tacticEn}
            </Text>
          </View>
        ) : null}

        {/* Rescue Warning */}
        {scan.behavioral.rescueTrigger ? (
          <View className="rounded-2xl border border-error/40 bg-error/10 p-5 gap-2">
            <Text className="text-base font-bold text-error">
              {isArabic
                ? "تنبيه إنقاذ عاجل: تواصل مع بنكك فوراً"
                : "Urgent Rescue Alert: Contact your bank immediately"}
            </Text>
            <Text className="text-sm text-foreground leading-6">
              {isArabic
                ? "يبدو أنك شاركت رمزاً أو شاشة أو أجريت تحويلاً. أوقف أي اتصال، جمّد البطاقة من تطبيق البنك، وغيّر كلمات المرور فوراً."
                : "It looks like you may have shared a code, screen, or transfer. End the call, freeze your card in your official banking app, and rotate passwords immediately."}
            </Text>
          </View>
        ) : null}

        {/* Explicit Cloud Consent Card */}
        {!scan.cloudConsentGranted &&
        !scan.remote &&
        !scan.isAnalyzingRemote &&
        !scan.offline ? (
          <View className="rounded-2xl bg-surface p-5 gap-3">
            <Text className="text-sm font-semibold text-muted-foreground">
              {t("safe_result_cloud_label")}
            </Text>
            <Text className="text-sm text-muted-foreground leading-6">
              {isArabic
                ? "تم الفحص محلياً على جهازك فقط. إذا أردت التحقق السحابي، سيُرسل هذا النص المنقّح بعد موافقتك:"
                : "This scan ran locally on your device only. If you opt in to a cloud check, only this redacted preview will be sent:"}
            </Text>
            <View className="rounded-xl bg-background p-3">
              <Text selectable className="text-xs text-foreground">
                {scan.redactedPreview}
              </Text>
            </View>
            <Button
              size="md"
              variant="secondary"
              onPress={requestCloudVerification}
            >
              <Text className="text-sm font-semibold text-foreground">
                {isArabic
                  ? "أوافق — أرسل للتحقق السحابي"
                  : "I Consent — Run Cloud Check"}
              </Text>
            </Button>
          </View>
        ) : null}

        {/* Cloud Verification Retry (online error only) */}
        {scan.remoteError &&
        !scan.offline &&
        !scan.remote &&
        !scan.isAnalyzingRemote ? (
          <View className="rounded-2xl bg-surface p-5 gap-3">
            <Text className="text-sm text-muted-foreground leading-6">
              {isArabic
                ? "تعذّر إتمام التحقق السحابي مؤقتاً. يمكنك المحاولة مرة أخرى."
                : "Cloud verification failed. You can retry the check."}
            </Text>
            <Button
              size="md"
              variant="secondary"
              onPress={requestCloudVerification}
            >
              <Text className="text-sm font-semibold text-foreground">
                {t("common_retry")}
              </Text>
            </Button>
          </View>
        ) : null}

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
          {(effectiveVerdict === "high_risk" ||
            scan.behavioral.rescueTrigger) &&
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
