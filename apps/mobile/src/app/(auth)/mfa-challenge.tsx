import React from "react";
import { AuthLayout } from "@/components/auth/auth-layout";
import { MfaChallengeForm } from "@/components/auth/mfa-challenge-form";
import { useI18n } from "@/lib/i18n";

export default function MfaChallengeScreen() {
  const { t } = useI18n();
  return (
    <AuthLayout title={t("safe_auth_mfa_title")}>
      <MfaChallengeForm />
    </AuthLayout>
  );
}
