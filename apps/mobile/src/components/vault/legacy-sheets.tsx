import * as Clipboard from "expo-clipboard";
import React from "react";
import { Share, View } from "react-native";
import QRCode from "react-native-qrcode-svg";
import { Button } from "@/components/ui/button";
import {
  Drawer,
  DrawerContent,
  DrawerFooter,
  DrawerHeader,
  DrawerScrollView,
  DrawerTitle,
} from "@/components/ui/drawer";
import { Text } from "@/components/ui/text";
import { useToast } from "@/components/ui/toast";
import type { GeneratedLegacyBundle } from "@/hooks/queries/use-digital-legacy";
import { useI18n } from "@/lib/i18n";

export function LegacyBundleSheet({
  visible,
  bundle,
  onClose,
}: {
  visible: boolean;
  bundle: GeneratedLegacyBundle | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();

  async function handleCopy(value: string) {
    await Clipboard.setStringAsync(value);
    toast.success(t("safe_legacy_copied"));
  }

  async function handleShare(title: string, message: string) {
    try {
      await Share.share({ title, message });
    } catch {
      // cancelled
    }
  }

  return (
    <Drawer visible={visible && bundle !== null} onClose={onClose}>
      <DrawerContent>
        <DrawerHeader>
          <DrawerTitle>{t("safe_legacy_bundle_sheet_title")}</DrawerTitle>
        </DrawerHeader>
        <DrawerScrollView>
          {bundle ? (
            <View className="gap-5 pb-4">
              <View className="rounded-2xl bg-surface p-4 gap-3">
                <Text className="text-sm font-semibold text-foreground">
                  {t("safe_legacy_share_a")}
                </Text>
                <Text
                  selectable
                  className="font-mono text-xs text-foreground bg-background rounded-xl p-3"
                >
                  {bundle.shareA}
                </Text>
                <View className="flex-row gap-2">
                  <Button
                    variant="secondary"
                    size="sm"
                    className="flex-1"
                    onPress={() => void handleCopy(bundle.shareA)}
                  >
                    <Text className="text-sm font-semibold text-foreground">
                      {t("safe_legacy_copy_share")}
                    </Text>
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    className="flex-1"
                    onPress={() =>
                      void handleShare(t("safe_legacy_share_a"), bundle.shareA)
                    }
                  >
                    <Text className="text-sm font-semibold text-foreground">
                      {t("safe_legacy_save_share")}
                    </Text>
                  </Button>
                </View>
              </View>

              <View className="rounded-2xl bg-surface p-4 gap-3 items-center">
                <Text className="text-sm font-semibold text-foreground self-start">
                  {t("safe_legacy_share_b")}
                </Text>
                <View className="rounded-2xl bg-white p-3">
                  <QRCode value={bundle.shareB} size={160} />
                </View>
                <Text
                  selectable
                  className="font-mono text-xs text-foreground bg-background rounded-xl p-3 w-full"
                >
                  {bundle.shareB}
                </Text>
                <View className="flex-row gap-2 w-full">
                  <Button
                    variant="secondary"
                    size="sm"
                    className="flex-1"
                    onPress={() => void handleCopy(bundle.shareB)}
                  >
                    <Text className="text-sm font-semibold text-foreground">
                      {t("safe_legacy_copy_share")}
                    </Text>
                  </Button>
                  <Button
                    variant="secondary"
                    size="sm"
                    className="flex-1"
                    onPress={() =>
                      void handleShare(t("safe_legacy_share_b"), bundle.shareB)
                    }
                  >
                    <Text className="text-sm font-semibold text-foreground">
                      {t("safe_legacy_save_share")}
                    </Text>
                  </Button>
                </View>
              </View>
            </View>
          ) : null}
        </DrawerScrollView>
        <DrawerFooter>
          <Button size="lg" onPress={onClose}>
            <Text className="text-base font-semibold text-primary-foreground">
              {t("common_close")}
            </Text>
          </Button>
        </DrawerFooter>
      </DrawerContent>
    </Drawer>
  );
}

export function LegacyUnlockedSheet({
  visible,
  json,
  onClose,
}: {
  visible: boolean;
  json: string | null;
  onClose: () => void;
}) {
  const { t } = useI18n();
  const toast = useToast();

  return (
    <Drawer visible={visible && json !== null} onClose={onClose}>
      <DrawerContent>
        <DrawerHeader>
          <DrawerTitle>{t("safe_legacy_title")}</DrawerTitle>
        </DrawerHeader>
        <DrawerScrollView>
          {json ? (
            <View className="gap-4 pb-4">
              <Text
                selectable
                className="font-mono text-xs text-foreground bg-surface rounded-2xl p-4"
              >
                {json}
              </Text>
              <View className="flex-row gap-2">
                <Button
                  variant="secondary"
                  size="lg"
                  className="flex-1"
                  onPress={() => {
                    void Clipboard.setStringAsync(json).then(() =>
                      toast.success(t("safe_legacy_copied")),
                    );
                  }}
                >
                  <Text className="text-base font-semibold text-foreground">
                    {t("safe_legacy_copy_share")}
                  </Text>
                </Button>
                <Button
                  variant="secondary"
                  size="lg"
                  className="flex-1"
                  onPress={() => {
                    void Share.share({
                      title: t("safe_legacy_title"),
                      message: json,
                    }).catch(() => {});
                  }}
                >
                  <Text className="text-base font-semibold text-foreground">
                    {t("safe_legacy_save_share")}
                  </Text>
                </Button>
              </View>
            </View>
          ) : null}
        </DrawerScrollView>
      </DrawerContent>
    </Drawer>
  );
}
