import { Stack } from "expo-router";
import { useI18n } from "@/lib/i18n";

export default function AuthLayout() {
  const { isArabic } = useI18n();
  return (
    <Stack
      screenOptions={{
        headerShown: false,
        animation: isArabic ? "slide_from_left" : "slide_from_right",
      }}
    >
      <Stack.Screen name="sign-in" />
      <Stack.Screen name="forgot-password" />
      <Stack.Screen name="mfa-challenge" />
    </Stack>
  );
}
