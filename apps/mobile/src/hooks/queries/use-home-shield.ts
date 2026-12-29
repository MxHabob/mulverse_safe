import { useCameraPermissions } from "expo-camera";
import { useCallback, useState } from "react";
import { Keyboard } from "react-native";
import { reviewContent } from "@/lib/local-review";
import { useAnalyzeScamMutation } from "./use-mobile-shield";

type LocalReviewResult = ReturnType<typeof reviewContent>;

export function useHomeShield() {
  const [permission, requestPermission] = useCameraPermissions();
  const [scannerOpen, setScannerOpen] = useState(false);
  const [input, setInput] = useState("");
  const [result, setResult] = useState<LocalReviewResult | undefined>();
  const analyzeMutation = useAnalyzeScamMutation();

  const inspect = useCallback(
    (value: string) => {
      Keyboard.dismiss();
      const trimmed = value.trim();
      if (!trimmed || trimmed.length > 8192) return;

      // Immediate zero-latency on-device evaluation
      setResult(reviewContent(trimmed));

      // Background cloud-assisted risk enrichment when online
      analyzeMutation.mutate({
        channel: trimmed.startsWith("http") ? "link" : "sms",
        content: trimmed,
        consent: true,
      });
    },
    [analyzeMutation],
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
      inspect(scannedValue);
    },
    [inspect],
  );

  const reset = useCallback(() => {
    setResult(undefined);
    setInput("");
    analyzeMutation.reset();
  }, [analyzeMutation]);

  return {
    input,
    setInput,
    result,
    remoteVerdict: analyzeMutation.data ?? null,
    isAnalyzingRemote: analyzeMutation.isPending,
    scannerOpen,
    openScanner,
    closeScanner,
    handleScanned,
    inspect,
    reset,
  };
}
