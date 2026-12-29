import React from "react";
import { ScrollView, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Text } from "@/components/ui/text";
import { useAuth } from "@/lib/api";
import { useEntitlements } from "@/hooks/use-entitlements";

export function CustomDrawerContent() {
  const insets = useSafeAreaInsets();
  const { displayName, role } = useAuth();
  const { isModuleEnabled } = useEntitlements();

  const mobileShieldEnabled = isModuleEnabled("mobile_shield");
  const aiRiskEnabled = isModuleEnabled("ai_risk");

  return (
    <ScrollView
      className="flex-1 bg-background"
      contentContainerStyle={{
        paddingTop: Math.max(insets.top, 16),
        paddingBottom: Math.max(insets.bottom, 16),
        paddingHorizontal: 16,
      }}
    >
      <View className="border-b border-border pb-4">
        <Text className="text-lg font-bold text-foreground">{displayName}</Text>
        <Text className="text-xs text-muted">{role}</Text>
      </View>
      <View className="mt-4 gap-2">
        <Text className="text-sm text-foreground">
          Mobile Shield: {mobileShieldEnabled ? "Active" : "Inactive"}
        </Text>
        <Text className="text-sm text-foreground">
          AI Risk Analysis: {aiRiskEnabled ? "Active" : "Inactive"}
        </Text>
      </View>
    </ScrollView>
  );
}
