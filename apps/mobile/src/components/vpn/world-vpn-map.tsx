import React, { useEffect } from "react";
import { View } from "react-native";
import Animated, {
  Easing,
  useAnimatedStyle,
  useSharedValue,
  withRepeat,
  withSpring,
  withTiming,
} from "react-native-reanimated";
import Svg, { Circle, Path } from "react-native-svg";
import { useTheme } from "@/hooks/use-theme";

export interface VpnLocation {
  code: string;
  name: string;
  nameAr: string;
  ip: string;
  latencyMs: number;
  /** Normalized 0..1000 X coordinate on equirectangular world map */
  x: number;
  /** Normalized 0..500 Y coordinate on equirectangular world map */
  y: number;
}

export const VPN_SERVERS: VpnLocation[] = [
  { code: "CA", name: "Canada", nameAr: "كندا", ip: "185.159.157.12", latencyMs: 48, x: 225, y: 125 },
  { code: "NL", name: "Netherlands", nameAr: "هولندا", ip: "149.102.228.44", latencyMs: 28, x: 514, y: 108 },
  { code: "CH", name: "Switzerland", nameAr: "سويسرا", ip: "185.159.158.91", latencyMs: 32, x: 522, y: 122 },
  { code: "DE", name: "Germany", nameAr: "ألمانيا", ip: "193.148.18.77", latencyMs: 30, x: 530, y: 112 },
  { code: "AE", name: "UAE", nameAr: "الإمارات", ip: "185.217.68.19", latencyMs: 24, x: 652, y: 185 },
  { code: "SA", name: "Saudi Arabia", nameAr: "السعودية", ip: "185.217.69.104", latencyMs: 22, x: 625, y: 188 },
  { code: "US", name: "United States", nameAr: "الولايات المتحدة", ip: "149.102.240.31", latencyMs: 56, x: 215, y: 155 },
  { code: "SG", name: "Singapore", nameAr: "سنغافورة", ip: "185.159.160.15", latencyMs: 64, x: 788, y: 246 },
];

// Lightweight vector continent outlines (1000x500 viewBox, ~2 KB total)
const WORLD_PATHS = [
  // North & Central America
  "M110,75 L275,65 L320,105 L280,165 L235,195 L205,230 L170,210 L135,165 L95,120 Z",
  // South America
  "M235,245 L295,245 L340,295 L315,380 L275,450 L250,435 L245,345 L220,285 Z",
  // Europe
  "M470,70 L575,65 L590,115 L550,145 L495,148 L465,120 Z",
  // Africa
  "M475,160 L565,160 L615,215 L595,310 L555,395 L515,390 L485,300 L455,225 Z",
  // Middle East & Asia
  "M585,75 L840,75 L885,145 L830,220 L775,260 L710,235 L650,225 L605,195 L580,145 Z",
  // Australia
  "M780,315 L875,315 L895,375 L845,405 L775,385 Z",
];

interface WorldVpnMapProps {
  activeLocation: VpnLocation;
  connected: boolean;
}

export function WorldVpnMap({ activeLocation, connected }: WorldVpnMapProps) {
  const theme = useTheme();
  const pulse = useSharedValue(0);
  const offsetX = useSharedValue(-(activeLocation.x - 500) * 0.45);
  const offsetY = useSharedValue(-(activeLocation.y - 250) * 0.45);

  useEffect(() => {
    pulse.value = withRepeat(
      withTiming(1, { duration: 1800, easing: Easing.out(Easing.ease) }),
      -1,
      false,
    );
  }, [pulse]);

  useEffect(() => {
    offsetX.value = withSpring(-(activeLocation.x - 500) * 0.45, {
      damping: 20,
      stiffness: 120,
    });
    offsetY.value = withSpring(-(activeLocation.y - 250) * 0.45, {
      damping: 20,
      stiffness: 120,
    });
  }, [activeLocation.x, activeLocation.y, offsetX, offsetY]);

  const mapStyle = useAnimatedStyle(() => ({
    transform: [{ translateX: offsetX.value }, { translateY: offsetY.value }, { scale: 1.45 }],
  }));

  const pulseStyle = useAnimatedStyle(() => ({
    transform: [{ scale: 1 + pulse.value * 1.9 }],
    opacity: 0.65 * (1 - pulse.value),
  }));

  const beaconColor = connected ? theme.success : theme.primary;

  return (
    <View className="h-72 w-full overflow-hidden rounded-2xl bg-surface items-center justify-center">
      <Animated.View style={[{ width: 500, height: 250 }, mapStyle]}>
        <Svg width={500} height={250} viewBox="0 0 1000 500">
          {WORLD_PATHS.map((d, idx) => (
            <Path
              key={idx}
              d={d}
              fill={theme.muted}
              stroke={theme.border}
              strokeWidth={2}
              strokeLinejoin="round"
            />
          ))}
          <Circle
            cx={activeLocation.x}
            cy={activeLocation.y}
            r={12}
            fill={beaconColor}
            opacity={0.25}
          />
        </Svg>
      </Animated.View>

      {/* Center Pulsing Beacon */}
      <View
        pointerEvents="none"
        className="absolute inset-0 items-center justify-center"
      >
        <Animated.View
          style={[
            {
              position: "absolute",
              width: 34,
              height: 34,
              borderRadius: 17,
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
    </View>
  );
}
