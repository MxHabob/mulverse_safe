import React from "react";
import { AuthLayout } from "@/components/auth/auth-layout";
import { ForgotPasswordForm } from "@/components/auth/forgot-password-form";
import { useI18n } from "@/lib/i18n";

export default function ForgotPasswordScreen() {
  const { t } = useI18n();
  return (
    <AuthLayout title={t("safe_auth_forgot_password")}>
      <ForgotPasswordForm />
    </AuthLayout>
  );
}
