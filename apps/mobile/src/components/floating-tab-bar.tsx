import React from "react";
import { Pressable, View } from "react-native";
import Animated, {
  useAnimatedStyle,
  withSpring,
} from "react-native-reanimated";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Text } from "@/components/ui/text";

export interface TabItem {
  key: string;
  label: string;
  icon: React.ReactNode;
}

interface FloatingTabBarProps {
  items: TabItem[];
  activeKey: string;
  onSelect: (key: string) => void;
}

export function FloatingTabBar({
  items,
  activeKey,
  onSelect,
}: FloatingTabBarProps) {
  const insets = useSafeAreaInsets();
  const bottomOffset = Math.max(insets.bottom, 12);

  return (
    <View
      style={{ bottom: bottomOffset }}
      className="absolute inset-x-4 flex-row items-center justify-around rounded-2xl border border-border bg-card/95 px-2 py-2 shadow-lg"
    >
      {items.map((item) => {
        const isActive = item.key === activeKey;
        return (
          <TabButton
            key={item.key}
            item={item}
            isActive={isActive}
            onPress={() => onSelect(item.key)}
          />
        );
      })}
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
  const animatedStyle = useAnimatedStyle(() => ({
    transform: [{ scale: withSpring(isActive ? 1.05 : 1) }],
  }));

  return (
    <Pressable onPress={onPress} className="items-center justify-center px-3 py-1">
      <Animated.View style={animatedStyle} className="items-center gap-1">
        {item.icon}
        <Text
          className={`text-xs font-medium ${
            isActive ? "text-primary" : "text-muted"
          }`}
        >
          {item.label}
        </Text>
      </Animated.View>
    </Pressable>
  );
}
