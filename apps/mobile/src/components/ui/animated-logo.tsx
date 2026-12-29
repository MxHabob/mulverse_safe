import React, { useEffect } from "react";
import { View } from "react-native";
import Animated, {
  Easing,
  useAnimatedProps,
  useAnimatedStyle,
  useSharedValue,
  withDelay,
  withSpring,
  withTiming,
} from "react-native-reanimated";
import Svg, { Defs, LinearGradient, Path, Stop } from "react-native-svg";

const AnimatedPath = Animated.createAnimatedComponent(Path);

const OUTER_PATH =
  "M192 0L362 77C376.667 83.6667 384 95.3333 384 112V228C384 262.667 372 293.667 348 321L347 228V118L192 48L37 118V228L36 321C12 293.667 0 262.667 0 228V112C0 95.3333 7.33333 83.6667 22 77L192 0Z";
const INNER_PATH =
  "M64 142C64 125.333 71.6667 122 87 132L192 210L297 132C312.333 122 320 125.333 320 142V317L270 357V206L192 263L114 206V304C114 320 120 333.667 132 345L248 410L192 442L94 375C74 361 64 342.333 64 319V142Z";

const OUTER_LENGTH = 1750;
const INNER_LENGTH = 1950;

interface AnimatedLogoProps {
  size?: number;
}

/**
 * World-class SVG path-drawing + gradient-fill reveal animation for the Mulverse Safe Logo.
 */
export function AnimatedLogo({ size = 82 }: AnimatedLogoProps) {
  const outerOffset = useSharedValue(OUTER_LENGTH);
  const innerOffset = useSharedValue(INNER_LENGTH);
  const fillOpacity = useSharedValue(0);
  const strokeOpacity = useSharedValue(1);
  const scale = useSharedValue(0.92);

  useEffect(() => {
    outerOffset.value = withTiming(0, {
      duration: 850,
      easing: Easing.bezier(0.22, 1, 0.36, 1),
    });
    innerOffset.value = withDelay(
      140,
      withTiming(0, {
        duration: 900,
        easing: Easing.bezier(0.22, 1, 0.36, 1),
      }),
    );
    fillOpacity.value = withDelay(
      620,
      withTiming(1, {
        duration: 420,
        easing: Easing.out(Easing.cubic),
      }),
    );
    strokeOpacity.value = withDelay(
      880,
      withTiming(0, {
        duration: 320,
        easing: Easing.out(Easing.quad),
      }),
    );
    scale.value = withDelay(
      620,
      withSpring(1, {
        damping: 14,
        stiffness: 150,
      }),
    );
  }, [fillOpacity, innerOffset, outerOffset, scale, strokeOpacity]);

  const outerAnimatedProps = useAnimatedProps(() => ({
    strokeDashoffset: outerOffset.value,
    fillOpacity: fillOpacity.value,
    strokeOpacity: strokeOpacity.value,
  }));

  const innerAnimatedProps = useAnimatedProps(() => ({
    strokeDashoffset: innerOffset.value,
    fillOpacity: fillOpacity.value,
    strokeOpacity: strokeOpacity.value,
  }));

  const containerStyle = useAnimatedStyle(() => ({
    transform: [{ scale: scale.value }],
  }));

  return (
    <View className="items-center justify-center">
      <Animated.View style={containerStyle}>
        <Svg viewBox="-4 -4 392 450" width={size} height={size} fill="none">
          <Defs>
            <LinearGradient
              id="safe_anim_grad_0"
              x1="0"
              y1="0"
              x2="315.914"
              y2="377.916"
              gradientUnits="userSpaceOnUse"
            >
              <Stop stopColor="#E53935" />
              <Stop offset="0.5" stopColor="#D32F2F" />
              <Stop offset="1" stopColor="#B71C1C" />
            </LinearGradient>
            <LinearGradient
              id="safe_anim_grad_1"
              x1="64"
              y1="126.375"
              x2="372.831"
              y2="376.864"
              gradientUnits="userSpaceOnUse"
            >
              <Stop stopColor="#E53935" />
              <Stop offset="0.5" stopColor="#D32F2F" />
              <Stop offset="1" stopColor="#B71C1C" />
            </LinearGradient>
          </Defs>
          <AnimatedPath
            d={OUTER_PATH}
            fillRule="evenodd"
            clipRule="evenodd"
            fill="url(#safe_anim_grad_0)"
            stroke="#EF5350"
            strokeWidth={7}
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeDasharray={OUTER_LENGTH}
            animatedProps={outerAnimatedProps}
          />
          <AnimatedPath
            d={INNER_PATH}
            fill="url(#safe_anim_grad_1)"
            stroke="#E53935"
            strokeWidth={7}
            strokeLinecap="round"
            strokeLinejoin="round"
            strokeDasharray={INNER_LENGTH}
            animatedProps={innerAnimatedProps}
          />
        </Svg>
      </Animated.View>
    </View>
  );
}
