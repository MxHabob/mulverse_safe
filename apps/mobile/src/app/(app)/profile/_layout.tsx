import { Stack } from "expo-router";
import { useI18n } from "@/lib/i18n";

export default function ProfileLayout() {
  const { isArabic } = useI18n();

  return (
    <Stack
      screenOptions={{
        headerShown: false,
        animation: isArabic ? "slide_from_left" : "slide_from_right",
      }}
    >
      <Stack.Screen name="index" />
      <Stack.Screen name="account" />
      <Stack.Screen name="security" />
      <Stack.Screen name="preferences" />
      <Stack.Screen name="notification-preferences" />
    </Stack>
  );
}
