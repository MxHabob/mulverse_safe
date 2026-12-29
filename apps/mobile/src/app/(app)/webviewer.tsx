import { useLocalSearchParams } from "expo-router";
import React, { useState } from "react";
import { View } from "react-native";
import { WebView } from "react-native-webview";
import { Header } from "@/components/header";
import { Screen } from "@/components/layout/screen";
import { Button } from "@/components/ui/button";
import { LoadingIndicator } from "@/components/ui/loading-indicator";
import { Text } from "@/components/ui/text";
import { useI18n } from "@/lib/i18n";
import { normalizeWebUrl } from "@/lib/web-urls";

const MULVERSE_WEB_URL = "https://mulverse.com";

function getParam(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value[0] : value;
}

export default function WebViewerScreen() {
  const { t } = useI18n();
  const params = useLocalSearchParams<{
    page?: string | string[];
    url?: string | string[];
    title?: string | string[];
  }>();
  const [retryKey, setRetryKey] = useState(0);
  const [isLoading, setIsLoading] = useState(true);
  const [loadProgress, setLoadProgress] = useState(0);
  const [loadFailed, setLoadFailed] = useState(false);

  const page = getParam(params.page);
  const requestedUrl = getParam(params.url);
  const requestedTitle = getParam(params.title);
  const urlOptions = { allowHttp: __DEV__ };
  const url = requestedUrl
    ? normalizeWebUrl(requestedUrl, urlOptions)
    : page === "mulverse" || page === "about"
      ? normalizeWebUrl(MULVERSE_WEB_URL, urlOptions)
      : null;

  const pageTitle = requestedTitle || t("safe_vision_title");

  return (
    <Screen
      edges={["bottom", "left", "right"]}
      header={<Header title={pageTitle} showBack />}
    >
      {url ? (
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
                variant="secondary"
                onPress={() => {
                  setLoadFailed(false);
                  setIsLoading(true);
                  setRetryKey((k) => k + 1);
                }}
              >
                <Text className="text-sm font-semibold text-foreground">
                  {t("common_retry")}
                </Text>
              </Button>
            </View>
          ) : (
            <WebView
              key={`${url}:${retryKey}`}
              source={{ uri: url }}
              originWhitelist={
                __DEV__ ? ["https://*", "http://*"] : ["https://*"]
              }
              mixedContentMode="never"
              allowFileAccess={false}
              allowFileAccessFromFileURLs={false}
              allowUniversalAccessFromFileURLs={false}
              javaScriptCanOpenWindowsAutomatically={false}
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
