import React from "react";
import { View } from "react-native";
import Svg, {
  Circle,
  Defs,
  G,
  LinearGradient,
  Path,
  Rect,
  Stop,
} from "react-native-svg";
import { Text } from "@/components/ui/text";
import { useTheme } from "@/hooks/use-theme";

interface PassHeroCardProps {
  title: string;
}

export function PassHeroCard({ title }: PassHeroCardProps) {
  const theme = useTheme();

  return (
    <View className="rounded-2xl bg-surface px-5 pt-5 pb-4 overflow-hidden">
      <Text className="text-lg font-bold text-foreground tracking-tight">
        {title}
      </Text>

      <View className="items-end mt-2">
        <Svg width={144} height={92} viewBox="0 0 144 92">
          <Defs>
            <LinearGradient id="vaultCoreGrad" x1="0" y1="0" x2="1" y2="1">
              <Stop offset="0%" stopColor={theme.primaryLight} />
              <Stop offset="55%" stopColor={theme.primary} />
              <Stop offset="100%" stopColor={theme.primaryDark} />
            </LinearGradient>
            <LinearGradient id="vaultKeyGrad" x1="0" y1="0" x2="1" y2="1">
              <Stop offset="0%" stopColor={theme.brandPurpleLight} />
              <Stop offset="100%" stopColor={theme.brandPurple} />
            </LinearGradient>
          </Defs>

          {/* Subtle Encryption Orbit Rings */}
          <Circle
            cx={94}
            cy={46}
            r={40}
            fill="none"
            stroke={theme.primary}
            strokeOpacity={0.12}
            strokeWidth={1.2}
          />
          <Circle
            cx={94}
            cy={46}
            r={30}
            fill="none"
            stroke={theme.primary}
            strokeOpacity={0.22}
            strokeWidth={1.2}
            strokeDasharray="4 4"
          />

          {/* Key */}
          <G transform="translate(26, 56) rotate(-32)">
            <Circle cx={0} cy={0} r={12} fill="url(#vaultKeyGrad)" />
            <Circle cx={0} cy={0} r={4.5} fill={theme.card} />
            <Rect
              x={10.5}
              y={-3.5}
              width={24}
              height={7}
              rx={3.5}
              fill="url(#vaultKeyGrad)"
            />
            <Rect
              x={22.5}
              y={3.5}
              width={4.5}
              height={6}
              rx={1.8}
              fill="url(#vaultKeyGrad)"
            />
            <Rect
              x={29.5}
              y={3.5}
              width={4.5}
              height={4.5}
              rx={1.8}
              fill="url(#vaultKeyGrad)"
            />
          </G>

          {/* Geometric Hex-Shield with Lock */}
          <Path
            d="M94 14 L120 25 V48 C120 63 108 74 94 79 C80 74 68 63 68 48 V25 Z"
            fill="url(#vaultCoreGrad)"
          />
          <Path
            d="M86 43 V38 C86 33.6 89.6 30 94 30 C98.4 30 102 33.6 102 38 V43"
            fill="none"
            stroke={theme.primaryForeground}
            strokeWidth={2.6}
            strokeLinecap="round"
          />
          <Rect
            x={83}
            y={43}
            width={22}
            height={17}
            rx={5}
            fill={theme.primaryForeground}
          />
          <Circle cx={94} cy={50.5} r={2.3} fill={theme.primary} />
          <Path
            d="M93 52 L95 52 L95.7 56.5 L92.3 56.5 Z"
            fill={theme.primary}
          />
        </Svg>
      </View>
    </View>
  );
}
