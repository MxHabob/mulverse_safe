import React from "react";
import { View } from "react-native";
import { Header } from "@/components/header";
import { Screen } from "@/components/layout/screen";
import { KeyboardAwareView } from "@/components/ui/keyboard-aware-view";
import { Text } from "@/components/ui/text";

interface AuthLayoutProps {
  title: string;
  children: React.ReactNode;
}

export function AuthLayout({ title, children }: AuthLayoutProps) {
  return (
    <Screen className="bg-background">
      <Header showBack />
      <KeyboardAwareView
        contentContainerStyle={{
          flexGrow: 1,
          justifyContent: "flex-start",
          paddingTop: 20,
          paddingHorizontal: 24,
        }}
      >
        <View className="w-full max-w-md self-center">
          <Text className="mb-6 text-2xl font-bold text-foreground">
            {title}
          </Text>
          {children}
        </View>
      </KeyboardAwareView>
    </Screen>
  );
}
