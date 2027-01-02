import { Search, ShieldCheck } from "@safe/icons/native";
import { useLocalSearchParams } from "expo-router";
import React, { useState } from "react";
import { Pressable, TextInput, View } from "react-native";
import { WebView } from "react-native-webview";
import { Header } from "@/components/header";
import { Screen } from "@/components/layout/screen";
import { Button } from "@/components/ui/button";
import { LoadingIndicator } from "@/components/ui/loading-indicator";
import { Text } from "@/components/ui/text";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";
import { reviewContent } from "@/lib/local-review";
import { normalizeWebUrl } from "@/lib/web-urls";

const MULVERSE_WEB_URL = "https://mulverse.com";

function getParam(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

export default function WebViewerScreen() {
  const { t, isArabic } = useI18n();
  const theme = useTheme();
  useScreenCaptureGuard(true, "protected-browser");

  const params = useLocalSearchParams<{
    page?: string | string[];
    url?: string | string[];
    title?: string | string[];
  }>();

  const page = getParam(params.page);
  const requestedUrl = getParam(params.url);
  const requestedTitle = getParam(params.title);
  const isAppWebPage = Boolean(page);

  const urlOptions = { allowHttp: __DEV__ };

  function isAllowedWebScheme(rawUrl: string): boolean {
    const trimmed = rawUrl.trim();
    if (!trimmed) return false;
    if (trimmed.toLowerCase() === "about:blank") return true;
    try {
      const parsed = new URL(trimmed);
      return (
        parsed.protocol === "https:" || (__DEV__ && parsed.protocol === "http:")
      );
    } catch {
      return false;
    }
  }

  function evaluateWebUrl(rawUrl: string): string | null {
    const trimmed = rawUrl.trim();
    if (!trimmed) return t("safe_webview_invalid_url");
    if (trimmed.toLowerCase() === "about:blank") return null;
    if (!isAllowedWebScheme(trimmed)) {
      return t("safe_browser_blocked_desc");
    }
    try {
      const review = reviewContent(trimmed);
      if (review.risk_score >= 65 || review.verdict === "high_risk") {
        const firstReason = review.reasons[0];
        return firstReason
          ? isArabic
            ? firstReason[0]
            : firstReason[1]
          : t("safe_browser_blocked_desc");
      }
      return null;
    } catch {
      return t("safe_webview_invalid_url");
    }
  }

  const normalizedRequestedUrl = requestedUrl
    ? normalizeWebUrl(requestedUrl, urlOptions)
    : null;
  const initialUrl = requestedUrl
    ? (normalizedRequestedUrl ?? requestedUrl.trim())
    : MULVERSE_WEB_URL;
  const initialBlocked = !isAppWebPage
    ? requestedUrl && !normalizedRequestedUrl
      ? (evaluateWebUrl(requestedUrl) ?? t("safe_webview_invalid_url"))
      : evaluateWebUrl(initialUrl)
    : null;

  const [addressInput, setAddressInput] = useState(
    normalizedRequestedUrl ??
      (requestedUrl ? requestedUrl.trim() : MULVERSE_WEB_URL),
  );
  const [activeUrl, setActiveUrl] = useState<string | null>(
    initialBlocked ? null : initialUrl,
  );
  const [blockedReason, setBlockedReason] = useState<string | null>(
    initialBlocked,
  );
  const [retryKey, setRetryKey] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [loadProgress, setLoadProgress] = useState(0);
  const [loadFailed, setLoadFailed] = useState(false);

  const pageTitle = requestedTitle || t("safe_home_protected_browser");

  function navigateToUrl(raw: string) {
    const candidate = raw.trim();
    if (!candidate) return;
    if (/^[a-z][a-z\d+.-]*:/i.test(candidate) && !/^https?:/i.test(candidate)) {
      setBlockedReason(t("safe_browser_blocked_desc"));
      setActiveUrl(null);
      return;
    }
    const withScheme = /^https?:\/\//i.test(candidate)
      ? candidate
      : `https://${candidate}`;
    const normalized = normalizeWebUrl(withScheme, urlOptions);
    if (!normalized) {
      setBlockedReason(
        evaluateWebUrl(withScheme) ?? t("safe_webview_invalid_url"),
      );
      setActiveUrl(null);
      return;
    }

    const blocked = evaluateWebUrl(normalized);
    if (blocked) {
      setBlockedReason(blocked);
      setActiveUrl(null);
      return;
    }

    setBlockedReason(null);
    setLoadFailed(false);
    setIsLoading(true);
    setAddressInput(normalized);
    setActiveUrl(normalized);
    setRetryKey((k) => k + 1);
  }

  return (
    <Screen
      edges={["bottom", "left", "right"]}
      header={<Header title={pageTitle} showBack />}
    >
      {!isAppWebPage ? (
        <View
          className="flex-row items-center gap-2.5 border-b border-border bg-surface px-4 py-2.5"
          style={{ direction: isArabic ? "rtl" : "ltr" }}
        >
          <ShieldCheck size={18} color={theme.primary} />
          <TextInput
            value={addressInput}
            onChangeText={setAddressInput}
            onSubmitEditing={() => navigateToUrl(addressInput)}
            placeholder={t("safe_browser_url_placeholder")}
            placeholderTextColor={theme.textMuted}
            autoCapitalize="none"
            autoCorrect={false}
            keyboardType="url"
            returnKeyType="go"
            selectTextOnFocus
            style={{ textAlign: "left" }}
            className="flex-1 rounded-xl bg-background px-3.5 py-2 text-sm text-foreground"
          />
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={t("safe_alerts_check_now")}
            onPress={() => navigateToUrl(addressInput)}
            className="h-9 w-9 items-center justify-center rounded-xl bg-primary active:opacity-85"
          >
            <Search size={16} color="#FFFFFF" />
          </Pressable>
        </View>
      ) : null}

      {blockedReason ? (
        <View className="flex-1 items-center justify-center px-6 gap-4">
          <Text className="text-lg font-bold text-foreground text-center">
            {t("safe_browser_blocked_title")}
          </Text>
          <Text className="text-base text-muted-foreground text-center">
            {t("safe_browser_blocked_desc")}
          </Text>
          <Text className="text-sm text-error text-center">
            {blockedReason}
          </Text>
          <Button
            size="lg"
            variant="secondary"
            onPress={() => navigateToUrl(MULVERSE_WEB_URL)}
          >
            <Text className="text-base font-semibold text-foreground">
              {t("safe_vision_cta")}
            </Text>
          </Button>
        </View>
      ) : activeUrl ? (
        <View style={{ flex: 1 }}>
          {isLoading ? (
            <View className="h-0.5 bg-surface overflow-hidden">
              <View
                className="h-full bg-primary"
                style={{ width: `${Math.round(loadProgress * 100)}%` }}
              />
            </View>
          ) : null}

          {loadFailed ? (
            <View className="flex-1 items-center justify-center px-6 gap-4">
              <Text className="text-base font-medium text-foreground text-center">
                {t("safe_webview_load_failed")}
              </Text>
              <Button
                size="lg"
                variant="secondary"
                onPress={() => {
                  setLoadFailed(false);
                  setIsLoading(true);
                  setRetryKey((k) => k + 1);
                }}
              >
                <Text className="text-base font-semibold text-foreground">
                  {t("common_retry")}
                </Text>
              </Button>
            </View>
          ) : (
            <WebView
              key={`${activeUrl}:${retryKey}`}
              source={{ uri: activeUrl }}
              incognito={!isAppWebPage}
              originWhitelist={
                __DEV__ ? ["https://*", "http://*"] : ["https://*"]
              }
              mixedContentMode="never"
              allowFileAccess={false}
              allowFileAccessFromFileURLs={false}
              allowUniversalAccessFromFileURLs={false}
              javaScriptCanOpenWindowsAutomatically={false}
              onShouldStartLoadWithRequest={(req) => {
                if (isAppWebPage) return true;
                const blocked = evaluateWebUrl(req.url);
                if (blocked) {
                  setBlockedReason(blocked);
                  setActiveUrl(null);
                  return false;
                }
                return true;
              }}
              onNavigationStateChange={(navState) => {
                if (isAppWebPage || !navState.url) return;
                if (navState.url.toLowerCase() === "about:blank") return;
                const blocked = evaluateWebUrl(navState.url);
                if (blocked) {
                  setBlockedReason(blocked);
                  setActiveUrl(null);
                  return;
                }
                setAddressInput(navState.url);
              }}
              onLoadStart={() => {
                setIsLoading(true);
                setLoadProgress(0.05);
                setLoadFailed(false);
              }}
              onLoadProgress={({ nativeEvent }) => {
                setLoadProgress(nativeEvent.progress);
              }}
              onLoadEnd={() => {
                setLoadProgress(1);
                setIsLoading(false);
              }}
              onError={() => {
                setIsLoading(false);
                setLoadProgress(0);
                setLoadFailed(true);
              }}
              onHttpError={(event) => {
                if (event.nativeEvent.statusCode >= 400) {
                  setIsLoading(false);
                  setLoadFailed(true);
                }
              }}
            />
          )}

          {isLoading && loadProgress < 0.2 ? (
            <View className="absolute inset-0 items-center justify-center bg-background/60">
              <LoadingIndicator size="lg" />
            </View>
          ) : null}
        </View>
      ) : (
        <View className="flex-1 items-center justify-center px-6">
          <Text className="text-base text-muted-foreground">
            {t("safe_webview_invalid_url")}
          </Text>
        </View>
      )}
    </Screen>
  );
}
