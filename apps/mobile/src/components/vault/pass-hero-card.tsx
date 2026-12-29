import { Logo } from "@safe/icons/native";
import React from "react";
import { View } from "react-native";
import Svg, {
  Circle,
  Defs,
  LinearGradient,
  Path,
  Rect,
  Stop,
} from "react-native-svg";
import { Badge } from "@/components/ui/badge";
import { Text } from "@/components/ui/text";
import { useTheme } from "@/hooks/use-theme";

interface PassHeroCardProps {
  title: string;
}

export function PassHeroCard({ title }: PassHeroCardProps) {
  const theme = useTheme();

  return (
    <View className="rounded-t-2xl bg-surface px-5 pt-5 pb-4 overflow-hidden">
      <View className="flex-row items-center justify-between">
        <View className="flex-row items-center gap-3">
          <View className="h-10 w-10 items-center justify-center rounded-2xl bg-background">
            <Logo size={24} />
          </View>
          <View className="gap-0.5">
            <Text className="text-lg font-bold text-foreground tracking-tight">
              {title}
            </Text>
            <Text className="text-xs text-muted-foreground">
              SQLCipher • Zero-Knowledge
            </Text>
          </View>
        </View>
        <Badge variant="success">AES-256</Badge>
      </View>

      <View className="items-end mt-3">
        <Svg width={150} height={64} viewBox="0 0 150 64">
          <Defs>
            <LinearGradient id="safeShield" x1="0" y1="0" x2="1" y2="1">
              <Stop offset="0%" stopColor={theme.primary} stopOpacity={0.95} />
              <Stop offset="100%" stopColor={theme.primaryDark} stopOpacity={0.85} />
            </LinearGradient>
          </Defs>

          {/* Minimal Key */}
          <Circle cx={26} cy={36} r={11} fill={theme.background} />
          <Circle cx={26} cy={36} r={4.5} fill={theme.primary} />
          <Rect x={35} y={33} width={28} height={6} rx={3} fill={theme.background} />
          <Rect x={52} y={39} width={5} height={6} rx={2} fill={theme.background} />

          {/* Masked Password Pill */}
          <Rect x={68} y={22} width={44} height={24} rx={12} fill={theme.background} />
          <Circle cx={80} cy={34} r={2.5} fill={theme.foreground} />
          <Circle cx={88} cy={34} r={2.5} fill={theme.foreground} />
          <Circle cx={96} cy={34} r={2.5} fill={theme.foreground} />
          <Circle cx={104} cy={34} r={2.5} fill={theme.foreground} />

          {/* Mulverse Shield Emblem */}
          <Path
            d="M128 8 L144 14 V32 C144 44 136 53 128 57 C120 53 112 44 112 32 V14 Z"
            fill="url(#safeShield)"
          />
          <Circle cx={128} cy={29} r={3.5} fill="#FFFFFF" />
          <Path d="M126.5 32 L129.5 32 L130.5 39 L125.5 39 Z" fill="#FFFFFF" />
        </Svg>
      </View>
    </View>
  );
}
