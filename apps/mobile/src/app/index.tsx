import { t } from "@safe/i18n";
import { ScrollView, Text, View } from "react-native";
import { SafeAreaView } from "react-native-safe-area-context";

const copy = t("ar");

const shieldFeatures = [
  copy.mobile.scamCenter,
  copy.mobile.scamAnalysis,
  copy.mobile.phishingLinks,
  copy.mobile.qrScanner,
  copy.mobile.dnsBlocking,
  copy.mobile.lookalikeDomains,
  copy.mobile.screenShareMonitor,
  copy.mobile.signedRules,
  copy.mobile.aiRisk,
  copy.mobile.feedbackEngine,
];

export default function MobileShieldHome() {
  return (
    <SafeAreaView className="flex-1 bg-background">
      <ScrollView className="flex-1 px-4 py-6">
        <Text className="text-2xl font-bold text-foreground">
          {copy.appName}
        </Text>
        <Text className="mt-1 text-sm text-muted">{copy.tagline}</Text>

        <View className="mt-6 gap-3">
          {shieldFeatures.map((label) => (
            <View
              key={label}
              className="rounded-xl border border-border bg-card p-4"
            >
              <Text className="text-base font-medium text-foreground">
                {label}
              </Text>
            </View>
          ))}
        </View>
      </ScrollView>
    </SafeAreaView>
  );
}
