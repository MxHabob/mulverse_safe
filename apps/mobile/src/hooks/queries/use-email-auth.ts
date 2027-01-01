import { useMutation } from "@tanstack/react-query";
import { useRouter } from "expo-router";
import { useCallback, useState } from "react";
import { useToast } from "@/components/ui/toast";
import { useAuth } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export type EmailAuthStep = "email" | "otp";

export function useEmailAuth() {
  const router = useRouter();
  const toast = useToast();
  const { requestEmailCode, verifyEmailCode } = useAuth();
  const { t } = useI18n();

  const [step, setStep] = useState<EmailAuthStep>("email");
  const [email, setEmail] = useState("");
  const [otp, setOtp] = useState("");
  const [error, setError] = useState<string | null>(null);

  const sendMutation = useMutation({
    mutationFn: (targetEmail: string) => requestEmailCode(targetEmail),
    onSuccess: (res) => {
      setError(null);
      setOtp("");
      setStep("otp");
      if (__DEV__ && res.dev_code) {
        toast.info(`OTP: ${res.dev_code}`);
      }
    },
    onError: (err: Error) => {
      setError(err.message);
    },
  });

  const verifyMutation = useMutation({
    mutationFn: ({
      targetEmail,
      code,
    }: {
      targetEmail: string;
      code: string;
    }) => verifyEmailCode({ email: targetEmail, code }),
    onSuccess: () => {
      setError(null);
      router.replace("/(app)/(drawer)/(tabs)");
    },
    onError: (err: Error) => {
      setError(err.message);
    },
  });

  const sendCode = useCallback(() => {
    const trimmed = email.trim().toLowerCase();
    if (!trimmed.includes("@") || !trimmed.includes(".")) {
      setError(t("safe_auth_invalid_email"));
      return;
    }
    sendMutation.mutate(trimmed);
  }, [email, sendMutation, t]);

  const verifyCode = useCallback(
    (codeOverride?: string) => {
      const code = (codeOverride ?? otp).trim();
      if (code.length < 6) return;
      verifyMutation.mutate({ targetEmail: email.trim().toLowerCase(), code });
    },
    [email, otp, verifyMutation],
  );

  const editEmail = useCallback(() => {
    setError(null);
    setOtp("");
    setStep("email");
  }, []);

  return {
    step,
    email,
    setEmail,
    otp,
    setOtp,
    error,
    isSending: sendMutation.isPending,
    isVerifying: verifyMutation.isPending,
    sendCode,
    verifyCode,
    editEmail,
  };
}
