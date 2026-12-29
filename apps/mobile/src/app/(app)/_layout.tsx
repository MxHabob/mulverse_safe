import { Drawer } from "expo-router/drawer";
import React from "react";
import { I18nManager, useWindowDimensions, View } from "react-native";
import type {
  LegacyPanGesture,
  PanGesture,
} from "react-native-gesture-handler";
import { CustomDrawerContent } from "@/components/custom-drawer-content";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";

function configureDrawerSwipe<T extends LegacyPanGesture | PanGesture>(
  pan: T,
): T {
  if ("activeOffsetX" in pan) {
    pan.activeOffsetX([-16, 16]).failOffsetY([-10, 10]).maxPointers(1);
  }
  return pan;
}

export default function AppDrawerLayout() {
  const { width } = useWindowDimensions();
  const theme = useTheme();
  const { isArabic } = useI18n();
  // Drawer translation must match native I18nManager coordinates even when locale switches dynamically.
  const nativeDirection = I18nManager.getConstants().isRTL ? "rtl" : "ltr";

  return (
    <View style={{ flex: 1, direction: nativeDirection }}>
      <Drawer
        drawerContent={(props) => <CustomDrawerContent {...props} />}
        screenOptions={{
          headerShown: false,
          drawerType: "front",
          drawerPosition: isArabic ? "right" : "left",
          swipeEnabled: true,
          swipeEdgeWidth: width,
          configureGestureHandler: configureDrawerSwipe,
          swipeMinDistance: 32,
          overlayColor: "rgba(0, 0, 0, 0.68)",
          drawerStyle: {
            width: Math.min(width * 0.84, 340),
            backgroundColor: theme.background,
          },
        }}
      >
        <Drawer.Screen name="(tabs)" />
        <Drawer.Screen name="profile" />
        <Drawer.Screen name="create-credential" options={{ swipeEnabled: false }} />
        <Drawer.Screen name="(modal)" />
        <Drawer.Screen name="webviewer" />
      </Drawer>
    </View>
  );
}
