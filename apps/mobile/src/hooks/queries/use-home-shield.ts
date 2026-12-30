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
import { getNetworkStatus } from "@/lib/network/online-manager";
import { redactPiiLocally } from "@/lib/pii-redactor";
import {
  type BehavioralAssessment,
  evaluateBehavioralScam,
} from "@/lib/scam-intelligence";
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
  behavioral: BehavioralAssessment;
  redactionCount: number;
  remote: ScamAnalysisResult | null;
  remoteError: boolean;
  offline: boolean;
  redirectedTo: string | null;
  httpStatus: number | null;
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
      const behavioral = evaluateBehavioralScam(trimmed);
      const redacted = redactPiiLocally(trimmed);
      const net = getNetworkStatus();
      const isOfflineNow = net.isKnown && !net.isConnected;
      const initialState: LatestScanState = {
        content: trimmed,
        channel,
        qrMeta,
        local,
        behavioral,
        redactionCount: redacted.redactedCount,
        remote: null,
        remoteError: isOfflineNow,
        offline: isOfflineNow,
        redirectedTo: null,
        httpStatus: null,
        isAnalyzingRemote: !isOfflineNow,
        scannedAt: Date.now(),
      };

      queryClient.setQueryData<LatestScanState | null>(
        LATEST_SCAN_KEY,
        initialState,
      );
      router.push("/(app)/scan-result" as never);

      if (isOfflineNow) return;

      const onSuccess = (remoteData: ScamAnalysisResult) => {
        queryClient.setQueryData<LatestScanState | null>(
          LATEST_SCAN_KEY,
          (prev) =>
            prev && prev.scannedAt === initialState.scannedAt
              ? {
                  ...prev,
                  remote: remoteData,
                  remoteError: false,
                  offline: false,
                  isAnalyzingRemote: false,
                }
              : prev,
        );
      };
      const onError = () => {
        const latestNet = getNetworkStatus();
        queryClient.setQueryData<LatestScanState | null>(
          LATEST_SCAN_KEY,
          (prev) =>
            prev && prev.scannedAt === initialState.scannedAt
              ? {
                  ...prev,
                  remoteError: true,
                  offline: latestNet.isKnown ? !latestNet.isConnected : true,
                  isAnalyzingRemote: false,
                }
              : prev,
        );
      };

      if (isPureUrl) {
        checkLinkMutation.mutate(
          { url: trimmed, consent: true },
          { onSuccess, onError },
        );
        const controller = new AbortController();
        const timer = setTimeout(() => controller.abort(), 3500);
        void fetch(trimmed, {
          method: "HEAD",
          redirect: "follow",
          signal: controller.signal,
        })
          .then((res) => {
            queryClient.setQueryData<LatestScanState | null>(
              LATEST_SCAN_KEY,
              (prev) =>
                prev && prev.scannedAt === initialState.scannedAt
                  ? {
                      ...prev,
                      redirectedTo: res.url || null,
                      httpStatus: res.status || null,
                    }
                  : prev,
            );
          })
          .catch(() => {})
          .finally(() => clearTimeout(timer));
      } else {
        analyzeMutation.mutate(
          {
            channel: channel === "qr" ? "qr" : "sms",
            content: redacted.redactedText,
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
