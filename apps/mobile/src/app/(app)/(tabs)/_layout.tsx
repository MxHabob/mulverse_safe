import { Tabs } from "expo-router";
import React from "react";
import { View } from "react-native";
import { SafeBottomTabs } from "@/components/safe-bottom-tabs";
import { useI18n } from "@/lib/i18n";

export default function TabsLayout() {
  const { isArabic } = useI18n();
  return (
    <View style={{ flex: 1, direction: isArabic ? "rtl" : "ltr" }}>
      <Tabs screenOptions={{ headerShown: false, tabBarStyle: { display: "none" } }}>
        <Tabs.Screen name="index" />
        <Tabs.Screen name="shield" />
        <Tabs.Screen name="vault" />
      </Tabs>
      <SafeBottomTabs />
    </View>
  );
}
