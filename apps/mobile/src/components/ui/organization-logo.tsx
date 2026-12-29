/**
 * @module @safe/mobile/components/ui/organization-logo
 *
 * Official vector & image logo component for Mulverse Safe institutions and organizations.
 * Supports vector SVG rendering with exact monorepo brand geometry, custom color overrides,
 * dynamic image URLs, and polished glow / container styles.
 */

import React, { useState } from "react";
import { View, type ViewStyle } from "react-native";
import { Image, type ImageSource } from "expo-image";
import { Logo } from "@safe/icons/native";
import { useTheme } from "@/hooks/use-theme";
import { useColorScheme } from "@/hooks/use-color-scheme";

interface OrganizationLogoProps {
  size?: number;
  logoUrl?: string | null;
  uri?: string | null;
  imageSource?: ImageSource;
  color?: string;
  dotColor?: string;
  withContainer?: boolean;
  containerStyle?: ViewStyle;
}

export const OrganizationLogo = React.memo<OrganizationLogoProps>(
  ({
    size = 48,
    logoUrl,
    uri,
    imageSource,
    color,
    dotColor,
    withContainer = false,
    containerStyle,
  }) => {
    const theme = useTheme();
    const colorScheme = useColorScheme();
    const isDark = colorScheme === "dark";
    const [imageError, setImageError] = useState(false);

    // Primary arc color: in dark theme, high-contrast text/white or custom brand color
    const primaryColor = color || (isDark ? theme.text : theme.primary);
    const resolvedDotColor = dotColor || theme.primaryLight;

    const resolvedLogoUrl = logoUrl ?? uri ?? null;

    // If an explicit image source or valid logoUrl is provided without error:
    const hasImage =
      !imageError && (Boolean(imageSource) || Boolean(resolvedLogoUrl));

    const logoContent = (
      <View
        className="items-center justify-center"
        pointerEvents="none"
        style={{
          width: size,
          height: size,
        }}
      >
        {hasImage ? (
          <Image
            source={imageSource || { uri: resolvedLogoUrl! }}
            style={{ width: size, height: size, borderRadius: size * 0.25 }}
            contentFit="contain"
            onError={() => setImageError(true)}
          />
        ) : (
          <Logo size={size} color={color} />
        )}
      </View>
    );

    if (withContainer) {
      const containerSize = size + 36;
      return (
        <View
          className="items-center justify-center border-[1.5px]"
          style={[
            {
              width: containerSize,
              height: containerSize,
              borderRadius: 24,
              backgroundColor: theme.backgroundSelected,
              borderColor: isDark
                ? "rgba(211, 47, 47, 0.3)"
                : "rgba(211, 47, 47, 0.2)",
              shadowColor: theme.primary,
              shadowOffset: { width: 0, height: 6 },
              shadowOpacity: 0.25,
              shadowRadius: 16,
              elevation: 6,
            },
            containerStyle,
          ]}
        >
          <View
            className="items-center justify-center"
            style={{
              width: size + 16,
              height: size + 16,
              borderRadius: 18,
              backgroundColor: isDark
                ? "rgba(211, 47, 47, 0.18)"
                : "rgba(211, 47, 47, 0.1)",
            }}
          >
            {logoContent}
          </View>
        </View>
      );
    }

    return logoContent;
  },
);

OrganizationLogo.displayName = "OrganizationLogo";
