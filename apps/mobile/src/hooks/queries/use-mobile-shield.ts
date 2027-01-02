import {
  unwrap,
  type FeedbackRequest,
  type LinkCheckRequest,
  type ScamAnalyzeRequest,
  type ScamAnalysisResult,
  type SignedRuleBundle,
  type VaultSyncRequest,
  type VaultSyncResponse,
} from "@safe/sdk";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect } from "react";
import { api, queryKeys, useAuth } from "@/lib/api";
import { getActiveRuleOverlay } from "@/lib/local-review";
import { verifySignedRuleBundle } from "@/lib/security/rules-bundle";

export function useLatestRulesQuery() {
  const query = useQuery<SignedRuleBundle>({
    queryKey: queryKeys.mobile.rules(),
    queryFn: async () =>
      verifySignedRuleBundle(await unwrap(api.getLatestRules())),
    staleTime: 1000 * 60 * 15,
    retry: 1,
  });

  useEffect(() => {
    if (query.data && !getActiveRuleOverlay()) {
      void verifySignedRuleBundle(query.data).catch(() => {});
    }
  }, [query.data]);

  return query;
}

export function useAnalyzeScamMutation() {
  return useMutation<ScamAnalysisResult, Error, ScamAnalyzeRequest>({
    mutationFn: (body) => unwrap(api.analyzeScam({ body })),
  });
}

export function useCheckLinkMutation() {
  return useMutation<ScamAnalysisResult, Error, LinkCheckRequest>({
    mutationFn: (body) => unwrap(api.checkLink({ body })),
  });
}

export function useSubmitFeedbackMutation() {
  const queryClient = useQueryClient();
  return useMutation<unknown, Error, FeedbackRequest>({
    mutationFn: (body) => unwrap(api.submitFeedback({ body })),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: queryKeys.mobile.feedback(),
      });
    },
  });
}

export function useSyncVaultMutation() {
  const queryClient = useQueryClient();
  const { userId } = useAuth();
  return useMutation<VaultSyncResponse, Error, VaultSyncRequest>({
    mutationFn: (body) => unwrap(api.syncVault({ body })),
    onSuccess: () => {
      void queryClient.invalidateQueries({
        queryKey: queryKeys.vault.items(userId),
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.vault.totp(),
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.vault.credentials(),
      });
      void queryClient.invalidateQueries({
        queryKey: queryKeys.vault.notes(),
      });
    },
  });
}
