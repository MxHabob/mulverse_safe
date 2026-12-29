import React from "react";
import type { StyleProp, ViewStyle } from "react-native";
import Svg, { Defs, LinearGradient, Path, Stop } from "react-native-svg";
import type { SvgProps } from "react-native-svg";

export interface LogoProps extends SvgProps {
  size?: number;
  color?: string;
  style?: StyleProp<ViewStyle>;
}

export const Logo: React.FC<LogoProps> = ({
  size = 24,
  color,
  style,
  ...props
}) => (
  <Svg
    viewBox="0 0 384 442"
    width={size}
    height={size}
    fill="none"
    style={style}
    aria-hidden={true}
    {...props}
  >
    <Defs>
      <LinearGradient
        id="safe_logo_grad_0"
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
        id="safe_logo_grad_1"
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
    <Path
      fillRule="evenodd"
      clipRule="evenodd"
      d="M192 0L362 77C376.667 83.6667 384 95.3333 384 112V228C384 262.667 372 293.667 348 321L347 228V118L192 48L37 118V228L36 321C12 293.667 0 262.667 0 228V112C0 95.3333 7.33333 83.6667 22 77L192 0Z"
      fill={color ?? "url(#safe_logo_grad_0)"}
    />
    <Path
      d="M64 142C64 125.333 71.6667 122 87 132L192 210L297 132C312.333 122 320 125.333 320 142V317L270 357V206L192 263L114 206V304C114 320 120 333.667 132 345L248 410L192 442L94 375C74 361 64 342.333 64 319V142Z"
      fill={color ?? "url(#safe_logo_grad_1)"}
    />
  </Svg>
);

export default Logo;
