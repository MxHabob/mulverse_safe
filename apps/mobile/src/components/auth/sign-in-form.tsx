import React from "react";
import { Pressable, View } from "react-native";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Text } from "@/components/ui/text";
import { useSignInForm } from "@/hooks/queries";
import { useI18n } from "@/lib/i18n";

export function SignInForm({ onSuccess }: { onSuccess?: () => void }) {
  const { t } = useI18n();
  const {
    identifier,
    setIdentifier,
    password,
    setPassword,
    errorMessage,
    isSubmitting,
    handleSignIn,
    goToForgotPassword,
  } = useSignInForm();

  return (
    <View className="gap-4">
      <Input
        value={identifier}
        onChangeText={setIdentifier}
        placeholder={t("safe_auth_identifier")}
        autoCapitalize="none"
      />
      <Input
        value={password}
        onChangeText={setPassword}
        placeholder={t("safe_auth_password")}
        secureTextEntry
      />
      {errorMessage ? (
        <Text className="text-xs text-destructive text-center">
          {errorMessage}
        </Text>
      ) : null}
      <Button
        disabled={isSubmitting}
        onPress={() => {
          onSuccess?.();
          handleSignIn();
        }}
      >
        <Text className="text-sm font-bold text-primary-foreground">
          {t("safe_auth_sign_in_btn")}
        </Text>
      </Button>
      <Pressable onPress={goToForgotPassword} className="items-center py-2">
        <Text className="text-xs font-medium text-primary">
          {t("safe_auth_forgot_password")}
        </Text>
      </Pressable>
    </View>
  );
}
