import React from "react";
import { Pressable, View } from "react-native";
import { AuthLayout } from "@/components/auth/auth-layout";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { OtpInput } from "@/components/ui/otp-input";
import { Text } from "@/components/ui/text";
import { useEmailAuth } from "@/hooks/queries";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useI18n } from "@/lib/i18n";

export default function EmailAuthScreen() {
  const { t } = useI18n();
  const {
    step,
    email,
    setEmail,
    otp,
    setOtp,
    error,
    isSending,
    isVerifying,
    sendCode,
    verifyCode,
    editEmail,
  } = useEmailAuth();

  useScreenCaptureGuard(step === "otp", "email-otp");

  return (
    <AuthLayout
      title={
        step === "email"
          ? t("safe_auth_email_title")
          : t("safe_auth_otp_title")
      }
    >
      {step === "email" ? (
        <View className="gap-4">
          <Input
            value={email}
            onChangeText={setEmail}
            placeholder={t("safe_auth_identifier")}
            autoCapitalize="none"
            keyboardType="email-address"
            returnKeyType="send"
            onSubmitEditing={sendCode}
          />
          {error ? (
            <Text className="text-xs text-destructive text-center">
              {error}
            </Text>
          ) : null}
          <Button size="lg" disabled={isSending} onPress={sendCode}>
            <Text className="text-base font-bold text-primary-foreground">
              {t("safe_auth_send_code")}
            </Text>
          </Button>
        </View>
      ) : (
        <View className="gap-5">
          <Text className="text-xs text-muted-foreground text-center">
            {email.trim().toLowerCase()}
          </Text>

          <OtpInput
            value={otp}
            onChangeText={setOtp}
            onComplete={(code) => verifyCode(code)}
            isLoading={isVerifying}
            error={error}
            autoFocus
          />

          <Button
            size="lg"
            disabled={isVerifying || otp.length < 6}
            onPress={() => verifyCode()}
          >
            <Text className="text-base font-bold text-primary-foreground">
              {t("safe_auth_sign_in_btn")}
            </Text>
          </Button>

          <Pressable onPress={editEmail} className="items-center py-2">
            <Text className="text-xs font-medium text-primary">
              {t("safe_auth_change_email")}
            </Text>
          </Pressable>
        </View>
      )}
    </AuthLayout>
  );
}
