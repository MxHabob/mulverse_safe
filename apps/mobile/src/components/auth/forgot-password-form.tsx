import { useRouter } from "expo-router";
import React, { useState } from "react";
import { Pressable, View } from "react-native";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Text } from "@/components/ui/text";
import { useI18n } from "@/lib/i18n";

export function ForgotPasswordForm() {
  const router = useRouter();
  const { t } = useI18n();
  const [identifier, setIdentifier] = useState("");

  return (
    <View className="gap-4">
      <Input
        value={identifier}
        onChangeText={setIdentifier}
        placeholder={t("safe_auth_identifier")}
        autoCapitalize="none"
      />
      <Button disabled={!identifier.trim()} onPress={() => router.back()}>
        <Text className="text-sm font-bold text-primary-foreground">
          {t("safe_auth_send_reset")}
        </Text>
      </Button>
      <Pressable onPress={() => router.back()} className="items-center py-2">
        <Text className="text-xs font-medium text-primary">
          {t("safe_common_back")}
        </Text>
      </Pressable>
    </View>
  );
}
