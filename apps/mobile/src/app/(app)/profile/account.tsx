import { useMemo } from "react";
import { Pressable, ScrollView, View } from "react-native";
import { z } from "zod";
import { Header } from "@/components/header";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Text } from "@/components/ui/text";
import { useOrganizations } from "@/hooks/queries";
import { useZodForm } from "@/hooks/use-form-validation";
import { useEntitlements } from "@/hooks/use-entitlements";
import { useAuth } from "@/lib/api";
import { useI18n } from "@/lib/i18n";

export default function ProfileAccountScreen() {
  const { isArabic, t } = useI18n();
  const { displayName, orgId, role } = useAuth();
  const { enabledModules } = useEntitlements();
  const {
    organizations,
    newOrgName,
    setNewOrgName,
    createOrg,
    switchOrg,
    isMutating,
  } = useOrganizations();

  const orgSchema = useMemo(
    () =>
      z.object({
        orgName: z.string().trim().min(2, t("safe_profile_org_label")),
      }),
    [t],
  );

  const orgForm = useZodForm({
    schema: orgSchema,
    initialValues: { orgName: newOrgName },
  });

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_profile_account_title")} showBack />
      <ScrollView
        className="flex-1 px-5 pt-4"
        contentContainerStyle={{ paddingBottom: 48, gap: 20 }}
        contentContainerClassName="w-full max-w-xl self-center"
      >
        <View className="rounded-2xl bg-surface p-5 gap-1.5">
          <Text className="text-lg font-bold text-foreground">
            {displayName}
          </Text>
          <Text className="text-sm text-muted-foreground">
            {t("safe_profile_role_label")}: {role}
          </Text>
        </View>

        {enabledModules.length > 0 ? (
          <View className="rounded-2xl bg-surface p-5 gap-3">
            <Text className="text-base font-semibold text-foreground">
              {t("safe_profile_plan_title")}
            </Text>
            <View className="flex-row flex-wrap gap-2">
              {enabledModules.map((mod) => (
                <Badge key={mod} variant="secondary">
                  {mod}
                </Badge>
              ))}
            </View>
          </View>
        ) : null}

        {/* Organizations Switcher */}
        <View className="gap-2">
          <Text className="px-2 text-sm font-medium text-muted-foreground">
            {t("safe_profile_org_label")}
          </Text>
          <View className="rounded-2xl bg-surface px-5 divide-y divide-border/30">
            {organizations.map((org) => {
              const isCurrent = org.id === orgId;
              return (
                <Pressable
                  key={org.id}
                  disabled={isCurrent || isMutating}
                  onPress={() => switchOrg(org.id)}
                  className="flex-row items-center justify-between py-4 active:opacity-75"
                >
                  <View className="flex-1 gap-0.5">
                    <Text className="text-base font-semibold text-foreground">
                      {org.name}
                    </Text>
                    <Text className="text-sm text-muted-foreground">
                      {org.role} • {org.plan_tier}
                    </Text>
                  </View>
                  {isCurrent ? <Badge variant="success">Active</Badge> : null}
                </Pressable>
              );
            })}
          </View>
        </View>

        {/* Create Organization */}
        <View className="rounded-2xl bg-surface p-5 gap-4">
          <Input
            value={newOrgName}
            onChangeText={(v) => {
              orgForm.setValue("orgName", v);
              setNewOrgName(v);
            }}
            onBlur={() => orgForm.markTouched("orgName")}
            error={orgForm.touched.orgName ? orgForm.errors.orgName : undefined}
            placeholder={t("safe_profile_org_label")}
          />
          <Button
            size="lg"
            disabled={isMutating}
            onPress={() => {
              if (!orgForm.validateAll()) return;
              createOrg();
            }}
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
