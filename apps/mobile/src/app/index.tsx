import { Redirect } from "expo-router";
import { View } from "react-native";
import { LoadingIndicator } from "@/components/ui/loading-indicator";
import { useAuth } from "@/lib/api";

export default function IndexGate() {
  const { isInitializing } = useAuth();

  if (isInitializing) {
    return (
      <View className="flex-1 items-center justify-center bg-background">
        <LoadingIndicator size="lg" />
      </View>
    );
  }

  return <Redirect href="/(app)/(drawer)/(tabs)" />;
}
