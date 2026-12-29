/**
 * @module @safe/mobile/components/ui/switch
 *
 * Mobile-native, RTL-safe Switch aligned with the mobile design system.
 */

import React, { useEffect } from "react";
import { Pressable } from "react-native";
import Animated, {
  useAnimatedStyle,
  useReducedMotion,
  useSharedValue,
  withSpring,
} from "react-native-reanimated";
import { useI18n } from "@/lib/i18n";

export interface SwitchProps {
  value: boolean;
  onValueChange?: (value: boolean) => void;
  disabled?: boolean;
  accessibilityLabel?: string;
}

export function Switch({
  value,
  onValueChange,
  disabled = false,
  accessibilityLabel,
}: SwitchProps) {
  const { isArabic } = useI18n();
  const reduceMotion = useReducedMotion();
  const progress = useSharedValue(value ? 1 : 0);

  useEffect(() => {
    progress.value = reduceMotion
      ? value
        ? 1
        : 0
      : withSpring(value ? 1 : 0, {
          damping: 18,
          stiffness: 280,
          mass: 0.7,
        });
  }, [progress, reduceMotion, value]);

  const thumbStyle = useAnimatedStyle(() => ({
    transform: [{ translateX: progress.value * (isArabic ? -22 : 22) }],
  }));

  return (
    <Pressable
      accessibilityRole="switch"
      accessibilityState={{ checked: value, disabled }}
      accessibilityLabel={accessibilityLabel}
      disabled={disabled}
      onPress={() => onValueChange?.(!value)}
      hitSlop={{ top: 8, bottom: 8, left: 6, right: 6 }}
      className={`h-[30px] w-[52px] justify-center rounded-full px-[3px] ${
        value ? "bg-primary" : "bg-inset"
      } ${disabled ? "opacity-45" : "active:opacity-90"}`}
    >
      <Animated.View
        className="h-6 w-6 rounded-full bg-white shadow-sm"
        style={thumbStyle}
      />
    </Pressable>
  );
}
