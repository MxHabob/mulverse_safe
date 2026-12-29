/**
 * @module @safe/mobile/components/ui/checkbox
 *
 * Mobile-native Checkbox aligned with @safe/ui tokens and RTL/LTR flow.
 */

import { Check } from "@safe/icons/native";
import React from "react";
import { Pressable, View } from "react-native";
import { Text } from "@/components/ui/text";
import { useTheme } from "@/hooks/use-theme";

export interface CheckboxProps {
  value: boolean;
  onValueChange?: (value: boolean) => void;
  label?: string;
  disabled?: boolean;
  accessibilityLabel?: string;
}

export function Checkbox({
  value,
  onValueChange,
  label,
  disabled = false,
  accessibilityLabel,
}: CheckboxProps) {
  const theme = useTheme();

  const box = (
    <View
      className={`h-[22px] w-[22px] shrink-0 items-center justify-center rounded-lg border-2 ${
        value ? "border-primary bg-primary" : "border-input bg-surface"
      }`}
    >
      {value ? (
        <Check size={13} color={theme.primaryForeground} strokeWidth={2.8} />
      ) : null}
    </View>
  );

  return (
    <Pressable
      accessibilityRole="checkbox"
      accessibilityState={{ checked: value, disabled }}
      accessibilityLabel={accessibilityLabel ?? label}
      disabled={disabled}
      onPress={() => onValueChange?.(!value)}
      hitSlop={12}
      className={`flex-row items-center gap-3 ${
        label ? "min-h-11" : ""
      } ${!disabled ? "active:opacity-75" : ""}`}
      style={disabled ? { opacity: 0.45 } : undefined}
    >
      {box}
      {label ? (
        <Text className="flex-1 text-start text-sm font-medium text-foreground">
          {label}
        </Text>
      ) : null}
    </Pressable>
  );
}
