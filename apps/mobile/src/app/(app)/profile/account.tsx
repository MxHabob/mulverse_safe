import { Pressable, ScrollView, View } from "react-native";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Text } from "@/components/ui/text";
import { useOrganizations } from "@/hooks/queries";
import { useAuth } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export default function ProfileAccountScreen() {
  const { isArabic, t } = useI18n();
  const { displayName, orgId, role } = useAuth();
  const {
    organizations,
    newOrgName,
    setNewOrgName,
    createOrg,
    switchOrg,
    isMutating,
  } = useOrganizations();

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_profile_account_title")} showBack />
      <ScrollView
        className="flex-1 px-4 pt-3"
        contentContainerStyle={{ paddingBottom: 48, gap: 16 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        <View className="rounded-2xl bg-surface p-4 gap-1.5">
          <Text className="text-base font-bold text-foreground">
            {displayName}
          </Text>
          <Text className="text-xs text-muted-foreground">
            {t("safe_profile_role_label")}: {role}
          </Text>
        </View>

        {/* Organizations Switcher */}
        <View className="gap-2">
          <Text className="px-2 text-xs font-medium text-muted-foreground">
            {t("safe_profile_org_label")}
          </Text>
          <View className="rounded-2xl bg-surface px-4 divide-y divide-border/30">
            {organizations.map((org) => {
              const isCurrent = org.id === orgId;
              return (
                <Pressable
                  key={org.id}
                  disabled={isCurrent || isMutating}
                  onPress={() => switchOrg(org.id)}
                  className="flex-row items-center justify-between py-3.5 active:opacity-75"
                >
                  <View className="flex-1 gap-0.5">
                    <Text className="text-sm font-semibold text-foreground">
                      {org.name}
                    </Text>
                    <Text className="text-xs text-muted-foreground">
                      {org.role} • {org.plan_tier}
                    </Text>
                  </View>
                  {isCurrent ? (
                    <Badge variant="success">Active</Badge>
                  ) : null}
                </Pressable>
              );
            })}
          </View>
        </View>

        {/* Create Organization */}
        <View className="rounded-2xl bg-surface p-4 gap-3">
          <Input
            value={newOrgName}
            onChangeText={setNewOrgName}
            placeholder={t("safe_profile_org_label")}
          />
          <Button
            size="lg"
            disabled={isMutating || newOrgName.trim().length < 2}
            onPress={createOrg}
          >
            <Text className="text-base font-semibold text-primary-foreground">
              {t("safe_vault_save")}
            </Text>
          </Button>
        </View>
      </ScrollView>
    </View>
  );
}
