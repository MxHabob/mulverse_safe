import Constants from "expo-constants";
import { Stack } from "expo-router";
import React, { useEffect } from "react";
import { Alert } from "react-native";
import { checkPostUpdateNotice } from "@/lib/app-updates";
import { useI18n } from "@/lib/i18n";

export default function AppStackLayout() {
  const { isArabic } = useI18n();

  useEffect(() => {
    const version = Constants.expoConfig?.version ?? "";
    if (!version) return;
    void checkPostUpdateNotice(version).then((updatedVersion) => {
      if (!updatedVersion) return;
      Alert.alert(
        isArabic ? "تم تحديث التطبيق" : "App Updated",
        isArabic
          ? `تم التحديث بنجاح إلى الإصدار v${updatedVersion}.`
          : `Successfully updated to v${updatedVersion}.`,
      );
    });
  }, [isArabic]);

  return (
    <Stack
      screenOptions={{
        headerShown: false,
        animation: isArabic ? "slide_from_left" : "slide_from_right",
      }}
    >
      <Stack.Screen name="(drawer)" />
      <Stack.Screen name="scan-result" />
      <Stack.Screen name="vault" />
      <Stack.Screen name="profile" />
      <Stack.Screen name="create-credential" />
      <Stack.Screen name="(modal)" options={{ presentation: "modal" }} />
      <Stack.Screen name="webviewer" />
    </Stack>
  );
}
