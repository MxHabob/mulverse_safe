import { useRouter } from "expo-router";
import React, { useState } from "react";
import { View } from "react-native";
import { Button } from "@/components/ui/button";
import { OtpInput } from "@/components/ui/otp-input";
import { Text } from "@/components/ui/text";
import { useI18n } from "@/lib/i18n";

export function MfaChallengeForm() {
  const router = useRouter();
  const { t } = useI18n();
  const [code, setCode] = useState("");

  return (
    <View className="gap-6 items-center">
      <OtpInput value={code} onChangeText={setCode} length={6} />
      <Button
        className="w-full"
        disabled={code.length < 6}
        onPress={() => router.replace("/(app)/(drawer)/(tabs)")}
      >
        <Text className="text-sm font-bold text-primary-foreground">
          {t("safe_auth_sign_in_btn")}
        </Text>
      </Button>
    </View>
  );
}
