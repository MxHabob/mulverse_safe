import React from "react";
import { View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Text } from "@/components/ui/text";

export const FLOATING_HEADER_OFFSET = 56;

interface HeaderProps {
  title: string;
  subtitle?: string;
  rightSlot?: React.ReactNode;
}

export function Header({ title, subtitle, rightSlot }: HeaderProps) {
  const insets = useSafeAreaInsets();
  return (
    <View
      style={{ paddingTop: Math.max(insets.top, 12) }}
      className="flex-row items-center justify-between border-b border-border bg-background px-4 pb-3"
    >
      <View className="flex-1">
        <Text className="text-lg font-bold text-foreground">{title}</Text>
        {subtitle ? (
          <Text className="text-xs text-muted">{subtitle}</Text>
        ) : null}
      </View>
      {rightSlot ? <View>{rightSlot}</View> : null}
    </View>
  );
}
