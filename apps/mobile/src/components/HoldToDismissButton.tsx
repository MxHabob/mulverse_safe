import React, { useEffect, useRef, useState } from "react";
import { Pressable, Text, View } from "react-native";

interface HoldToDismissButtonProps {
  label: string;
  holdingLabel: string;
  holdDurationMs?: number;
  onComplete: () => void;
}

/**
 * Panic-breaker control: requires holding down continuously (default 3000ms)
 * to dismiss a critical scam warning, preventing impulsive taps under pressure.
 */
export function HoldToDismissButton({
  label,
  holdingLabel,
  holdDurationMs = 3000,
  onComplete,
}: HoldToDismissButtonProps) {
  const [progress, setProgress] = useState(0);
  const [holding, setHolding] = useState(false);
  const timerRef = useRef<ReturnType<typeof setInterval> | null>(null);
  const startedAtRef = useRef<number>(0);

  const stopHold = () => {
    if (timerRef.current) {
      clearInterval(timerRef.current);
      timerRef.current = null;
    }
    setHolding(false);
    setProgress(0);
  };

  useEffect(() => stopHold, []);

  const startHold = () => {
    stopHold();
    setHolding(true);
    startedAtRef.current = Date.now();
    timerRef.current = setInterval(() => {
      const elapsed = Date.now() - startedAtRef.current;
      const pct = Math.min(1, elapsed / holdDurationMs);
      setProgress(pct);
      if (pct >= 1) {
        stopHold();
        onComplete();
      }
    }, 50);
  };

  return (
    <Pressable
      onPressIn={startHold}
      onPressOut={stopHold}
      accessibilityRole="button"
      accessibilityLabel={label}
      className="relative overflow-hidden rounded-lg border border-border bg-secondary px-4 py-3"
    >
      <View
        style={{ width: `${Math.round(progress * 100)}%` }}
        className="absolute inset-y-0 start-0 bg-destructive/20"
      />
      <Text className="text-center text-sm font-semibold text-foreground">
        {holding
          ? `${holdingLabel} (${Math.max(1, Math.ceil((1 - progress) * (holdDurationMs / 1000)))}s)`
          : label}
      </Text>
    </Pressable>
  );
}
