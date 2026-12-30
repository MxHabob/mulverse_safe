import { Stack } from "expo-router";
import React from "react";
import { useI18n } from "@/lib/i18n";

export default function AppStackLayout() {
  const { isArabic } = useI18n();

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
