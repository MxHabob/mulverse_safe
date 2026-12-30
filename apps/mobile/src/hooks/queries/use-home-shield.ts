import type { ScamAnalysisResult } from "@safe/sdk";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCameraPermissions } from "expo-camera";
import { useRouter } from "expo-router";
import { useCallback, useState } from "react";
import { Keyboard } from "react-native";
import {
  classifyQrPayload,
  type QrPayloadMeta,
  reviewContent,
} from "@/lib/local-review";
import {
  useAnalyzeScamMutation,
  useCheckLinkMutation,
} from "./use-mobile-shield";

export type LocalReviewResult = ReturnType<typeof reviewContent>;
export type ScanSourceChannel = "link" | "sms" | "qr";

export interface LatestScanState {
  content: string;
  channel: ScanSourceChannel;
  qrMeta: QrPayloadMeta | null;
  local: LocalReviewResult;
  remote: ScamAnalysisResult | null;
  isAnalyzingRemote: boolean;
  scannedAt: number;
}

const LATEST_SCAN_KEY = ["shield", "latest-scan"] as const;

export function useLatestScanResult() {
  const query = useQuery<LatestScanState | null>({
    queryKey: LATEST_SCAN_KEY,
    queryFn: () => null,
    initialData: null,
    staleTime: Infinity,
  });
  return query.data;
}

export function useHomeShield() {
  const router = useRouter();
  const queryClient = useQueryClient();
  const [permission, requestPermission] = useCameraPermissions();
  const [scannerOpen, setScannerOpen] = useState(false);
  const [input, setInput] = useState("");
  const analyzeMutation = useAnalyzeScamMutation();
  const checkLinkMutation = useCheckLinkMutation();

  const inspect = useCallback(
    (value: string, explicitChannel?: ScanSourceChannel) => {
      Keyboard.dismiss();
      const trimmed = value.trim();
      if (!trimmed || trimmed.length > 8192) return;

      const isPureUrl = /^https?:\/\/[^\s]+$/i.test(trimmed);
      const channel: ScanSourceChannel =
        explicitChannel ?? (isPureUrl ? "link" : "sms");
      const qrMeta = channel === "qr" ? classifyQrPayload(trimmed) : null;
      const local = reviewContent(trimmed);
      const initialState: LatestScanState = {
        content: trimmed,
        channel,
        qrMeta,
        local,
        remote: null,
        isAnalyzingRemote: true,
        scannedAt: Date.now(),
      };

      queryClient.setQueryData<LatestScanState | null>(
        LATEST_SCAN_KEY,
        initialState,
      );
      router.push("/(app)/scan-result" as never);

      const onSuccess = (remoteData: ScamAnalysisResult) => {
        queryClient.setQueryData<LatestScanState | null>(
          LATEST_SCAN_KEY,
          (prev) =>
            prev && prev.scannedAt === initialState.scannedAt
              ? { ...prev, remote: remoteData, isAnalyzingRemote: false }
              : prev,
        );
      };
      const onError = () => {
        queryClient.setQueryData<LatestScanState | null>(
          LATEST_SCAN_KEY,
          (prev) =>
            prev && prev.scannedAt === initialState.scannedAt
              ? { ...prev, isAnalyzingRemote: false }
              : prev,
        );
      };

      if (isPureUrl) {
        checkLinkMutation.mutate(
          { url: trimmed, consent: true },
          { onSuccess, onError },
        );
      } else {
        analyzeMutation.mutate(
          {
            channel: channel === "qr" ? "qr" : "sms",
            content: trimmed,
            consent: true,
          },
          { onSuccess, onError },
        );
      }
    },
    [analyzeMutation, checkLinkMutation, queryClient, router],
  );

  const openScanner = useCallback(async () => {
    try {
      if (!permission?.granted) {
        const res = await requestPermission();
        if (!res.granted) return;
      }
      setScannerOpen(true);
    } catch {
      // Camera permission denied
    }
  }, [permission?.granted, requestPermission]);

  const closeScanner = useCallback(() => {
    setScannerOpen(false);
  }, []);

  const handleScanned = useCallback(
    (scannedValue: string) => {
      setScannerOpen(false);
      setInput(scannedValue);
      inspect(scannedValue, "qr");
    },
    [inspect],
  );

  const reset = useCallback(() => {
    setInput("");
    analyzeMutation.reset();
    checkLinkMutation.reset();
    queryClient.setQueryData<LatestScanState | null>(LATEST_SCAN_KEY, null);
  }, [analyzeMutation, checkLinkMutation, queryClient]);

  return {
    input,
    setInput,
    scannerOpen,
    openScanner,
    closeScanner,
    handleScanned,
    inspect,
    reset,
  };
}
