import { useMutation } from "@tanstack/react-query";
import { useRouter } from "expo-router";
import { useCallback, useState } from "react";
import { useAuth } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export function useSignInForm() {
  const router = useRouter();
  const { t } = useI18n();
  const { loginWithCredentials } = useAuth();
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const loginMutation = useMutation({
    mutationFn: ({ email, pass }: { email: string; pass: string }) =>
      loginWithCredentials(email, pass),
    onSuccess: () => {
      setErrorMessage(null);
      router.replace("/(app)/(drawer)/(tabs)");
    },
    onError: (err: Error) => {
      setErrorMessage(err.message);
    },
  });

  const handleSignIn = useCallback(() => {
    const email = identifier.trim();
    if (!email.includes("@") || password.length < 8) {
      setErrorMessage(t("safe_auth_invalid_email"));
      return;
    }
    loginMutation.mutate({ email, pass: password });
  }, [identifier, loginMutation, password, t]);

  const continueAsGuest = useCallback(() => {
    router.replace("/(app)/(drawer)/(tabs)");
  }, [router]);

  const goToForgotPassword = useCallback(() => {
    router.push("/(auth)/forgot-password");
  }, [router]);

  return {
    identifier,
    setIdentifier,
    password,
    setPassword,
    errorMessage,
    isSubmitting: loginMutation.isPending,
    handleSignIn,
    continueAsGuest,
    goToForgotPassword,
  };
}
