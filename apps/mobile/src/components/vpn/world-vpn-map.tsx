import worldMap from "@svg-maps/world";
import { LinearGradient } from "expo-linear-gradient";
import React, { useEffect, useMemo, useState } from "react";
import {
  type LayoutChangeEvent,
  StyleSheet,
  useWindowDimensions,
  View,
} from "react-native";
import Animated, {
  Easing,
  useAnimatedStyle,
  useSharedValue,
  withRepeat,
  withTiming,
} from "react-native-reanimated";
import Svg, { Path } from "react-native-svg";
import { useTheme } from "@/hooks/use-theme";

export interface VpnLocation {
  code: string;
  name: string;
  nameAr: string;
  ip: string;
  latencyMs: number;
}

export function countryFlag(code: string): string {
  const upper = code.trim().toUpperCase();
  if (upper.length !== 2) return "⚡";
  return String.fromCodePoint(
    0x1f1e6 + upper.charCodeAt(0) - 65,
    0x1f1e6 + upper.charCodeAt(1) - 65,
  );
}

export const VPN_SERVERS: VpnLocation[] = [
  { code: "YE", name: "Yemen", nameAr: "اليمن", ip: "—", latencyMs: 38 },
  {
    code: "SA",
    name: "Saudi Arabia",
    nameAr: "السعودية",
    ip: "185.217.69.104",
    latencyMs: 22,
  },
  {
    code: "AE",
    name: "UAE",
    nameAr: "الإمارات",
    ip: "185.217.68.19",
    latencyMs: 24,
  },
  {
    code: "NL",
    name: "Netherlands",
    nameAr: "هولندا",
    ip: "149.102.228.44",
    latencyMs: 28,
  },
  {
    code: "DE",
    name: "Germany",
    nameAr: "ألمانيا",
    ip: "193.148.18.77",
    latencyMs: 30,
  },
  {
    code: "CH",
    name: "Switzerland",
    nameAr: "سويسرا",
    ip: "185.159.158.91",
    latencyMs: 32,
  },
  {
    code: "CA",
    name: "Canada",
    nameAr: "كندا",
    ip: "185.159.157.12",
    latencyMs: 48,
  },
  {
    code: "US",
    name: "United States",
    nameAr: "الولايات المتحدة",
    ip: "149.102.240.31",
    latencyMs: 56,
  },
  {
    code: "SG",
    name: "Singapore",
    nameAr: "سنغافورة",
    ip: "185.159.160.15",
    latencyMs: 64,
  },
];

const VB_W = 1010;
const VB_H = 666;

function getPathBounds(path: string): {
  x: number;
  y: number;
  width: number;
  height: number;
} {
  const tokens = path.match(/[a-zA-Z]|-?\d*\.?\d+/g);
  if (!tokens) return { x: VB_W / 2, y: VB_H / 2, width: 80, height: 60 };

  let x = 0;
  let y = 0;
  let cmd = "";
  let minX = Infinity;
  let maxX = -Infinity;
  let minY = Infinity;
  let maxY = -Infinity;

  for (let i = 0; i < tokens.length; ) {
    const tok = tokens[i];
    if (/^[a-zA-Z]$/.test(tok)) {
      cmd = tok;
      i += 1;
      continue;
    }
    if (cmd === "M" || cmd === "L") {
      x = parseFloat(tokens[i++]);
      y = parseFloat(tokens[i++]);
      if (cmd === "M") cmd = "L";
    } else if (cmd === "m" || cmd === "l") {
      x += parseFloat(tokens[i++]);
      y += parseFloat(tokens[i++]);
      if (cmd === "m") cmd = "l";
    } else if (cmd === "H") {
      x = parseFloat(tokens[i++]);
    } else if (cmd === "h") {
      x += parseFloat(tokens[i++]);
    } else if (cmd === "V") {
      y = parseFloat(tokens[i++]);
    } else if (cmd === "v") {
      y += parseFloat(tokens[i++]);
    } else if (cmd === "C") {
      x = parseFloat(tokens[i + 4]);
      y = parseFloat(tokens[i + 5]);
      i += 6;
    } else if (cmd === "c") {
      x += parseFloat(tokens[i + 4]);
      y += parseFloat(tokens[i + 5]);
      i += 6;
    } else {
      i += 1;
      continue;
    }
    if (!Number.isNaN(x) && !Number.isNaN(y)) {
      if (x < minX) minX = x;
      if (x > maxX) maxX = x;
      if (y < minY) minY = y;
      if (y > maxY) maxY = y;
    }
  }

  if (!Number.isFinite(minX)) {
    return { x: VB_W / 2, y: VB_H / 2, width: 80, height: 60 };
  }
  return {
    x: (minX + maxX) / 2,
    y: (minY + maxY) / 2,
    width: Math.max(8, maxX - minX),
    height: Math.max(8, maxY - minY),
  };
}

interface WorldVpnMapProps {
  activeLocation?: VpnLocation;
  connected: boolean;
}

export function WorldVpnMap({ activeLocation, connected }: WorldVpnMapProps) {
  const theme = useTheme();
  const pulse = useSharedValue(0);
  const [viewport, setViewport] = useState<{
    width: number;
    height: number;
  } | null>(null);

  const activeId = activeLocation?.code.toLowerCase() ?? "";

  useEffect(() => {
    pulse.value = withRepeat(
      withTiming(1, { duration: 1800, easing: Easing.out(Easing.ease) }),
      -1,
      false,
    );
  }, [pulse]);

  const pulseStyle = useAnimatedStyle(() => ({
    transform: [{ scale: 1 + pulse.value * 2.1 }],
    opacity: 0.6 * (1 - pulse.value),
  }));

  // Compute crisp native SVG viewBox with tighter zoom & lower-center camera framing
  const camera = useMemo(() => {
    if (!viewport) return null;
    const loc = worldMap.locations.find((l) => l.id === activeId);
    const bounds = loc
      ? getPathBounds(loc.path)
      : { x: VB_W / 2, y: VB_H / 2, width: 120, height: 90 };

    const aspect = viewport.width / Math.max(1, viewport.height);
    const targetH = Math.max(
      26,
      Math.min(
        115,
        Math.max(bounds.height * 1.38, (bounds.width * 1.38) / aspect),
      ),
    );
    const targetW = targetH * aspect;

    // Frame country slightly below center (58%) to leave clear headroom for status overlay
    const vbX = Math.max(0, Math.min(VB_W - targetW, bounds.x - targetW * 0.5));
    const vbY = Math.max(
      0,
      Math.min(VB_H - targetH, bounds.y - targetH * 0.58),
    );

    const beaconLeft = ((bounds.x - vbX) / targetW) * viewport.width;
    const beaconTop = ((bounds.y - vbY) / targetH) * viewport.height;

    return {
      viewBox: `${vbX.toFixed(1)} ${vbY.toFixed(1)} ${targetW.toFixed(1)} ${targetH.toFixed(1)}`,
      beaconLeft,
      beaconTop,
    };
  }, [activeId, viewport]);

  const handleLayout = (e: LayoutChangeEvent) => {
    const { width, height } = e.nativeEvent.layout;
    if (width > 0 && height > 0) {
      setViewport((prev) =>
        prev &&
        Math.abs(prev.width - width) < 1 &&
        Math.abs(prev.height - height) < 1
          ? prev
          : { width, height },
      );
    }
  };

  const beaconColor = connected ? theme.success : theme.primary;

  return (
    <View
      onLayout={handleLayout}
      className="flex-1 w-full overflow-hidden bg-background items-center justify-center"
    >
      {viewport && camera ? (
        <>
          <Svg
            width={viewport.width}
            height={viewport.height}
            viewBox={camera.viewBox}
          >
            {worldMap.locations.map((loc) => {
              const isSelected = loc.id === activeId;
              return (
                <Path
                  key={loc.id}
                  d={loc.path}
                  fill={isSelected ? beaconColor : theme.muted}
                  fillOpacity={isSelected ? 0.36 : 1}
                  stroke={isSelected ? beaconColor : theme.border}
                  strokeWidth={isSelected ? 0.6 : 0.28}
                  strokeLinejoin="round"
                />
              );
            })}
          </Svg>

          <LinearGradient
            colors={[`${theme.background}CC`, `${theme.background}00`]}
            locations={[0, 1]}
            pointerEvents="none"
            style={{
              position: "absolute",
              left: 0,
              right: 0,
              top: 0,
              height: 110,
            }}
          />

          <LinearGradient
            colors={[`${theme.background}00`, theme.background]}
            locations={[0, 1]}
            pointerEvents="none"
            style={{
              position: "absolute",
              left: 0,
              right: 0,
              bottom: 0,
              height: 84,
            }}
          />

          {activeId ? (
            <View
              pointerEvents="none"
              style={{
                position: "absolute",
                left: camera.beaconLeft - 19,
                top: camera.beaconTop - 19,
                width: 38,
                height: 38,
                alignItems: "center",
                justifyContent: "center",
              }}
            >
              <Animated.View
                style={[
                  {
                    position: "absolute",
                    width: 38,
                    height: 38,
                    borderRadius: 19,
                    backgroundColor: beaconColor,
                  },
                  pulseStyle,
                ]}
              />
              <View
                style={{
                  width: 18,
                  height: 18,
                  borderRadius: 9,
                  backgroundColor: "#FFFFFF",
                  alignItems: "center",
                  justifyContent: "center",
                }}
              >
                <View
                  style={{
                    width: 8,
                    height: 8,
                    borderRadius: 4,
                    backgroundColor: beaconColor,
                  }}
                />
              </View>
            </View>
          ) : null}
        </>
      ) : null}
    </View>
  );
}
