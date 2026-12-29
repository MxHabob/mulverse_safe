import { Link } from "expo-router";
import { View } from "react-native";
import { Text } from "@/components/ui/text";
import { useI18n } from "@/lib/i18n";

export default function NotFoundScreen() {
  const { t } = useI18n();
  return (
    <View className="flex-1 items-center justify-center bg-background p-6 gap-4">
      <Text className="text-xl font-bold text-foreground">
        {t("common_error")}
      </Text>
      <Link href="/" className="text-sm font-semibold text-primary">
        {t("safe_nav_alerts")}
      </Link>
    </View>
  );
}
