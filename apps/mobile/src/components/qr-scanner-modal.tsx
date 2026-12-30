import { Bolt, XMark } from "@safe/icons/native";
import { type BarcodeScanningResult, CameraView } from "expo-camera";
import React, { useEffect, useRef, useState } from "react";
import {
  type LayoutChangeEvent,
  Modal,
  Pressable,
  StyleSheet,
  View,
} from "react-native";
import Animated, {
  useAnimatedStyle,
  useSharedValue,
  withSpring,
} from "react-native-reanimated";
import { SafeAreaView } from "react-native-safe-area-context";
import Svg, { Defs, Mask, Rect } from "react-native-svg";
import { useI18n } from "@/lib/i18n";

interface QrScannerModalProps {
  visible: boolean;
  onClose: () => void;
  onScanned: (data: string) => void;
}

const DEFAULT_BOX = 200;

export function QrScannerModal({
  visible,
  onClose,
  onScanned,
}: QrScannerModalProps) {
  const { isArabic, t } = useI18n();
  const lockedRef = useRef(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [torchOn, setTorchOn] = useState(false);
  const [frameSize, setFrameSize] = useState({ width: 0, height: 0 });

  const boxX = useSharedValue(0);
  const boxY = useSharedValue(0);
  const boxW = useSharedValue(DEFAULT_BOX);
  const boxH = useSharedValue(DEFAULT_BOX);

  const resetBrackets = (w: number, h: number) => {
    boxW.set(DEFAULT_BOX);
    boxH.set(DEFAULT_BOX);
    boxX.set(Math.max(0, (w - DEFAULT_BOX) / 2));
    boxY.set(Math.max(0, (h - DEFAULT_BOX) / 2));
  };

  useEffect(() => {
    if (!visible) {
      if (timerRef.current) clearTimeout(timerRef.current);
    } else if (frameSize.width > 0 && frameSize.height > 0) {
      boxW.set(DEFAULT_BOX);
      boxH.set(DEFAULT_BOX);
      boxX.set(Math.max(0, (frameSize.width - DEFAULT_BOX) / 2));
      boxY.set(Math.max(0, (frameSize.height - DEFAULT_BOX) / 2));
    }
  }, [visible, frameSize.width, frameSize.height, boxH, boxW, boxX, boxY]);

  const handleLayout = (e: LayoutChangeEvent) => {
    const { width, height } = e.nativeEvent.layout;
    setFrameSize({ width, height });
    if (!lockedRef.current) {
      resetBrackets(width, height);
    }
  };

  const handleBarcodeScanned = (result: BarcodeScanningResult) => {
    const data = result.data?.trim();
    if (!data) return;

    const bounds = result.bounds;
    if (
      bounds &&
      bounds.size.width > 16 &&
      bounds.size.height > 16 &&
      frameSize.width > 0
    ) {
      const pad = 10;
      const targetW = Math.min(
        frameSize.width - 20,
        Math.max(64, bounds.size.width + pad * 2),
      );
      const targetH = Math.min(
        frameSize.height - 20,
        Math.max(64, bounds.size.height + pad * 2),
      );
      const targetX = Math.max(
        10,
        Math.min(frameSize.width - targetW - 10, bounds.origin.x - pad),
      );
      const targetY = Math.max(
        10,
        Math.min(frameSize.height - targetH - 10, bounds.origin.y - pad),
      );

      const springConfig = { damping: 20, stiffness: 280, mass: 0.55 };
      boxX.set(withSpring(targetX, springConfig));
      boxY.set(withSpring(targetY, springConfig));
      boxW.set(withSpring(targetW, springConfig));
      boxH.set(withSpring(targetH, springConfig));
    }

    if (lockedRef.current) return;
    lockedRef.current = true;
    timerRef.current = setTimeout(() => {
      onScanned(data);
    }, 260);
  };

  const bracketStyle = useAnimatedStyle(() => ({
    position: "absolute",
    left: boxX.value,
    top: boxY.value,
    width: boxW.value,
    height: boxH.value,
  }));

  return (
    <Modal
      visible={visible}
      transparent
      animationType="fade"
      onRequestClose={onClose}
      onShow={() => {
        lockedRef.current = false;
      }}
    >
      <View className="flex-1 bg-black/95 justify-center px-5">
        <SafeAreaView className="items-center justify-center">
          <View
            onLayout={handleLayout}
            className="w-full aspect-[3/4] rounded-[28px] overflow-hidden bg-black"
          >
            <CameraView
              style={StyleSheet.absoluteFill}
              facing="back"
              enableTorch={torchOn}
              barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
              onBarcodeScanned={handleBarcodeScanned}
            />

            {frameSize.width > 0 && frameSize.height > 0 ? (
              <Svg
                width={frameSize.width}
                height={frameSize.height}
                style={StyleSheet.absoluteFill}
                pointerEvents="none"
              >
                <Defs>
                  <Mask id="camRoundedMask">
                    <Rect
                      x={0}
                      y={0}
                      width={frameSize.width}
                      height={frameSize.height}
                      fill="#FFFFFF"
                    />
                    <Rect
                      x={0}
                      y={0}
                      width={frameSize.width}
                      height={frameSize.height}
                      rx={28}
                      ry={28}
                      fill="#000000"
                    />
                  </Mask>
                </Defs>
                <Rect
                  x={0}
                  y={0}
                  width={frameSize.width}
                  height={frameSize.height}
                  fill="#0A0A0C"
                  mask="url(#camRoundedMask)"
                />
              </Svg>
            ) : null}

            {/* Top Controls: Flash & Close */}
            <View
              pointerEvents="box-none"
              style={{ direction: isArabic ? "rtl" : "ltr" }}
              className="absolute inset-x-0 top-0 flex-row items-center justify-between p-4"
            >
              <Pressable
                accessibilityRole="button"
                accessibilityLabel={t("safe_scanner_flash")}
                onPress={() => setTorchOn((v) => !v)}
                className={`h-10 w-10 items-center justify-center rounded-full ${
                  torchOn ? "bg-white" : "bg-black/50"
                } active:opacity-75`}
              >
                <Bolt size={18} color={torchOn ? "#000000" : "#FFFFFF"} />
              </Pressable>

              <Pressable
                accessibilityRole="button"
                accessibilityLabel={t("common_close")}
                onPress={onClose}
                className="h-10 w-10 items-center justify-center rounded-full bg-black/50 active:opacity-75"
              >
                <XMark size={18} color="#FFFFFF" />
              </Pressable>
            </View>

            {/* Live Tracking White Corner Brackets (always physical LTR coordinates) */}
            {frameSize.width > 0 ? (
              <Animated.View
                pointerEvents="none"
                style={[{ direction: "ltr" }, bracketStyle]}
              >
                <View style={[styles.corner, styles.topLeft]} />
                <View style={[styles.corner, styles.topRight]} />
                <View style={[styles.corner, styles.bottomLeft]} />
                <View style={[styles.corner, styles.bottomRight]} />
              </Animated.View>
            ) : null}
          </View>
        </SafeAreaView>
      </View>
    </Modal>
  );
}

const styles = StyleSheet.create({
  corner: {
    position: "absolute",
    width: 32,
    height: 32,
    borderColor: "#FFFFFF",
  },
  topLeft: {
    left: 0,
    top: 0,
    borderLeftWidth: 3.5,
    borderTopWidth: 3.5,
    borderTopLeftRadius: 16,
  },
  topRight: {
    right: 0,
    top: 0,
    borderRightWidth: 3.5,
    borderTopWidth: 3.5,
    borderTopRightRadius: 16,
  },
  bottomLeft: {
    left: 0,
    bottom: 0,
    borderLeftWidth: 3.5,
    borderBottomWidth: 3.5,
    borderBottomLeftRadius: 16,
  },
  bottomRight: {
    right: 0,
    bottom: 0,
    borderRightWidth: 3.5,
    borderBottomWidth: 3.5,
    borderBottomRightRadius: 16,
  },
});
