import { Plus } from "@safe/icons/native";
import { LinearGradient } from "expo-linear-gradient";
import React, { useEffect, useState } from "react";
import { Keyboard, Platform, Pressable, View } from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { useTheme } from "@/hooks/use-theme";

export interface TabItem {
  key: string;
  label: string;
  icon: (active: boolean) => React.ReactNode;
}

interface FloatingTabBarProps {
  items: TabItem[];
  activeKey: string;
  onSelect: (key: string) => void;
  onAddPress?: () => void;
  addAccessibilityLabel?: string;
}

function buildBottomOverlayColors(hex: string): [string, string, ...string[]] {
  const clean = hex.startsWith("#") ? hex.slice(1) : "0A0A0A";
  const full =
    clean.length === 3
      ? clean
          .split("")
          .map((c) => c + c)
          .join("")
      : clean.length === 6
        ? clean
        : "0A0A0A";
  return [
    `#${full}00`,
    `#${full}33`,
    `#${full}80`,
    `#${full}cc`,
    `#${full}f2`,
    `#${full}ff`,
  ];
}

export function FloatingTabBar({
  items,
  activeKey,
  onSelect,
  onAddPress,
  addAccessibilityLabel,
}: FloatingTabBarProps) {
  const insets = useSafeAreaInsets();
  const theme = useTheme();
  const [isKeyboardOpen, setIsKeyboardOpen] = useState(false);

  useEffect(() => {
    const showEvent =
      Platform.OS === "ios" ? "keyboardWillShow" : "keyboardDidShow";
    const hideEvent =
      Platform.OS === "ios" ? "keyboardWillHide" : "keyboardDidHide";

    const showSub = Keyboard.addListener(showEvent, () => {
      setIsKeyboardOpen(true);
    });
    const hideSub = Keyboard.addListener(hideEvent, () => {
      setIsKeyboardOpen(false);
    });

    return () => {
      showSub.remove();
      hideSub.remove();
    };
  }, []);

  if (isKeyboardOpen) return null;

  const bottom = Math.max(insets.bottom, 14) + 6;
  const overlayColors = buildBottomOverlayColors(theme.background);

  return (
    <View
      pointerEvents="box-none"
      className="absolute inset-x-0 bottom-0 z-50"
    >
      <LinearGradient
        colors={overlayColors}
        locations={[0, 0.25, 0.5, 0.75, 0.9, 1]}
        pointerEvents="none"
        style={{
          position: "absolute",
          left: 0,
          right: 0,
          bottom: 0,
          height: bottom + 78,
        }}
      />
      <View
        pointerEvents="box-none"
        style={{ paddingBottom: bottom }}
        className="flex-row items-center justify-between px-7"
      >
        <View className="flex-row items-center gap-7">
          {items.map((item) => (
            <TabButton
              key={item.key}
              item={item}
              isActive={item.key === activeKey}
              onPress={() => onSelect(item.key)}
            />
          ))}
        </View>

        {onAddPress ? (
          <Pressable
            accessibilityRole="button"
            accessibilityLabel={addAccessibilityLabel}
            onPress={onAddPress}
            className="h-14 w-14 items-center justify-center rounded-2xl bg-foreground shadow-lg active:opacity-80"
          >
            <Plus size={24} color={theme.background} />
          </Pressable>
        ) : null}
      </View>
    </View>
  );
}

function TabButton({
  item,
  isActive,
  onPress,
}: {
  item: TabItem;
  isActive: boolean;
  onPress: () => void;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={item.label}
      accessibilityState={{ selected: isActive }}
      onPress={onPress}
      className="h-11 w-11 items-center justify-center rounded-full active:opacity-75"
    >
      <View>{item.icon(isActive)}</View>
    </Pressable>
  );
}
