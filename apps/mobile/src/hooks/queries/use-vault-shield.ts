import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useCameraPermissions } from "expo-camera";
import { requireOptionalNativeModule } from "expo-modules-core";
import { useLocalSearchParams, useRouter } from "expo-router";
import { useCallback, useEffect, useMemo, useState } from "react";
import { Alert, AppState, Platform } from "react-native";
import { useToast } from "@/components/ui/toast";
import { queryKeys, useAuth } from "@/lib/api";
import { getSecureItem, setSecureItem, STORAGE_KEYS } from "@/lib/api/storage";
import { useI18n } from "@/lib/i18n";
import { reviewContent } from "@/lib/local-review";
import { parseOtpAuthUri } from "@/lib/vault/totp";
import {
  exportVaultRootKitNative,
  type ExportedVaultRecoveryKit,
} from "@/lib/vault/vault-crypto";
import {
  restoreVaultFromRecoveryKit,
  syncVaultSnapshot,
} from "@/lib/vault/vault-sync";
import {
  addCredential,
  addTotpAccount,
  addVaultNote,
  analyzeVaultHealth,
  authenticateVault,
  deleteCredential,
  deleteTotpAccount,
  deleteVaultNote,
  generateStrongPassword,
  getOrCreateVaultRootBundle,
  isStrongPassword,
  isVaultSessionUnlocked,
  listCredentials,
  listTotpAccounts,
  listVaultNotes,
  lockVaultSession,
  type TotpAccount,
  type VaultCredential,
  type VaultNote,
} from "@/lib/vault/vault-store";
export type VaultSection = "passwords" | "totp" | "notes" | "health";

const VAULT_UNLOCKED_KEY = ["vault", "unlocked"] as const;

const recoveryKitExportedKey = (org: string, user: string) =>
  `${STORAGE_KEYS.RECOVERY_KIT_EXPORTED}:${org}:${user}`;
const recoveryKitPromptedKey = (org: string, user: string) =>
  `${STORAGE_KEYS.RECOVERY_KIT_PROMPTED}:${org}:${user}`;

export function useVaultShield(options?: { section?: VaultSection }) {
  const { isArabic, t } = useI18n();
  const toast = useToast();
  const queryClient = useQueryClient();
  const router = useRouter();
  const { isAuthenticated, userId, orgId } = useAuth();
  const [permission, requestPermission] = useCameraPermissions();
  const params = useLocalSearchParams<{ create?: string; ts?: string }>();

  const [searchQuery, setSearchQuery] = useState("");
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [scannerMode, setScannerMode] = useState<"totp" | "service" | null>(
    null,
  );
  const scannerOpen = scannerMode !== null;

  const unlockedQuery = useQuery<boolean>({
    queryKey: VAULT_UNLOCKED_KEY,
    queryFn: () => isVaultSessionUnlocked(),
    initialData: () => isVaultSessionUnlocked(),
    staleTime: Infinity,
  });
  const unlocked = unlockedQuery.data && isVaultSessionUnlocked();
  const setUnlocked = useCallback(
    (value: boolean) => {
      queryClient.setQueryData<boolean>(VAULT_UNLOCKED_KEY, value);
    },
    [queryClient],
  );

  const lockVault = useCallback(async () => {
    await lockVaultSession();
    setUnlocked(false);
  }, [setUnlocked]);

  useEffect(() => {
    const sub = AppState.addEventListener("change", (next) => {
      if (next !== "active") {
        void lockVaultSession().then(() => setUnlocked(false));
      }
    });
    return () => {
      sub.remove();
    };
  }, [setUnlocked]);
  const [addingCred, setAddingCred] = useState(false);
  const [service, setService] = useState("");
  const [domain, setDomain] = useState("");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  const [addingNote, setAddingNote] = useState(false);
  const [noteTitle, setNoteTitle] = useState("");
  const [noteContent, setNoteContent] = useState("");

  const totpQuery = useQuery<TotpAccount[]>({
    queryKey: queryKeys.vault.totp(),
    queryFn: listTotpAccounts,
    enabled: unlocked,
    staleTime: Infinity,
  });

  const credentialsQuery = useQuery<VaultCredential[]>({
    queryKey: queryKeys.vault.credentials(),
    queryFn: listCredentials,
    enabled: unlocked,
    staleTime: Infinity,
  });

  const notesQuery = useQuery<VaultNote[]>({
    queryKey: queryKeys.vault.notes(),
    queryFn: listVaultNotes,
    enabled: unlocked,
    staleTime: Infinity,
  });

  const [isSyncing, setIsSyncing] = useState(false);

  const totpItems = useMemo(() => {
    const all = totpQuery.data ?? [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return all;
    return all.filter(
      (i) =>
        i.issuer.toLowerCase().includes(q) ||
        i.account.toLowerCase().includes(q),
    );
  }, [searchQuery, totpQuery.data]);

  const creds = useMemo(() => {
    const all = credentialsQuery.data ?? [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return all;
    return all.filter(
      (c) =>
        c.service.toLowerCase().includes(q) ||
        c.domain.toLowerCase().includes(q) ||
        c.username.toLowerCase().includes(q),
    );
  }, [credentialsQuery.data, searchQuery]);

  const notes = useMemo(() => {
    const all = notesQuery.data ?? [];
    const q = searchQuery.trim().toLowerCase();
    if (!q) return all;
    return all.filter(
      (n) =>
        n.title.toLowerCase().includes(q) ||
        n.content.toLowerCase().includes(q),
    );
  }, [notesQuery.data, searchQuery]);

  const health = useMemo(
    () => analyzeVaultHealth(credentialsQuery.data ?? []),
    [credentialsQuery.data],
  );

  useEffect(() => {
    if (options?.section !== "totp" || totpItems.length === 0) return;
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, [options?.section, totpItems.length]);

  const openTotpScanner = useCallback(async () => {
    if (!permission?.granted) {
      const res = await requestPermission();
      if (!res.granted) return;
    }
    setScannerMode("totp");
  }, [permission?.granted, requestPermission]);

  const openServiceScanner = useCallback(async () => {
    if (!permission?.granted) {
      const res = await requestPermission();
      if (!res.granted) return;
    }
    setScannerMode("service");
  }, [permission?.granted, requestPermission]);

  const closeScanner = useCallback(() => {
    setScannerMode(null);
  }, []);

  const isRiskyVaultDomain = useCallback((candidate: string): boolean => {
    const trimmed = candidate.trim();
    if (!trimmed) return false;
    try {
      const review = reviewContent(trimmed);
      return (
        review.verdict === "high_risk" ||
        review.indicators.some(
          (id) =>
            id === "identity" ||
            id === "brand_impersonation" ||
            id === "blocked_domain",
        )
      );
    } catch {
      return true;
    }
  }, []);

  const handleScannedQr = useCallback(
    async (raw: string) => {
      const mode = scannerMode;
      setScannerMode(null);
      if (mode === "service") {
        try {
          const parsedUrl = new URL(raw.trim());
          const host = parsedUrl.hostname.replace(/^www\./, "");
          if (isRiskyVaultDomain(raw.trim()) || isRiskyVaultDomain(host)) {
            toast.error(t("safe_alerts_high_risk"));
            return;
          }
          const label = host.split(".")[0] || host;
          setDomain(host);
          setService(label.charAt(0).toUpperCase() + label.slice(1));
        } catch {
          const fallback = raw.trim().slice(0, 40);
          if (isRiskyVaultDomain(fallback)) {
            toast.error(t("safe_alerts_high_risk"));
            return;
          }
          setService(fallback);
        }
        return;
      }
      const parsed = parseOtpAuthUri(raw);
      if (!parsed) {
        toast.error(t("safe_vault_invalid_qr"));
        return;
      }
      const created = await addTotpAccount(parsed);
      queryClient.setQueryData<TotpAccount[]>(
        queryKeys.vault.totp(),
        (prev = []) => [created, ...prev],
      );
    },
    [isRiskyVaultDomain, queryClient, scannerMode, t, toast],
  );

  const removeTotp = useCallback(
    async (id: string) => {
      await deleteTotpAccount(id);
      queryClient.setQueryData<TotpAccount[]>(
        queryKeys.vault.totp(),
        (prev = []) => prev.filter((item) => item.id !== id),
      );
    },
    [queryClient],
  );

  const unlockVault = useCallback(async () => {
    const ok = await authenticateVault(t("safe_vault_unlock_prompt"));
    if (!ok) return;
    setUnlocked(true);
  }, [t]);

  const generatePassword = useCallback(async () => {
    const generated = await generateStrongPassword(18);
    setPassword(generated);
  }, []);

  const saveCredential = useCallback(async () => {
    if (!service.trim() || !username.trim() || !password) return;
    if (domain.trim() && isRiskyVaultDomain(domain.trim())) {
      toast.error(t("safe_alerts_high_risk"));
      return;
    }
    const created = await addCredential({
      service: service.trim(),
      domain: domain.trim(),
      username: username.trim(),
      password,
    });
    queryClient.setQueryData<VaultCredential[]>(
      queryKeys.vault.credentials(),
      (prev = []) => [created, ...prev],
    );
    setService("");
    setDomain("");
    setUsername("");
    setPassword("");
    setAddingCred(false);
  }, [
    domain,
    isRiskyVaultDomain,
    password,
    queryClient,
    service,
    t,
    toast,
    username,
  ]);

  const removeCredential = useCallback(
    async (id: string) => {
      await deleteCredential(id);
      queryClient.setQueryData<VaultCredential[]>(
        queryKeys.vault.credentials(),
        (prev = []) => prev.filter((item) => item.id !== id),
      );
    },
    [queryClient],
  );

  const saveNote = useCallback(async () => {
    if (!noteTitle.trim() || !noteContent.trim()) return;
    const created = await addVaultNote({
      title: noteTitle.trim(),
      content: noteContent.trim(),
    });
    queryClient.setQueryData<VaultNote[]>(
      queryKeys.vault.notes(),
      (prev = []) => [created, ...prev],
    );
    setNoteTitle("");
    setNoteContent("");
    setAddingNote(false);
  }, [noteContent, noteTitle, queryClient]);

  const removeNote = useCallback(
    async (id: string) => {
      await deleteVaultNote(id);
      queryClient.setQueryData<VaultNote[]>(
        queryKeys.vault.notes(),
        (prev = []) => prev.filter((item) => item.id !== id),
      );
    },
    [queryClient],
  );

  const syncCloudVault = useCallback(() => {
    if (!isAuthenticated || isSyncing) return;
    void (async () => {
      setIsSyncing(true);
      try {
        await syncVaultSnapshot({ userId, orgId });
        await Promise.all([
          queryClient.invalidateQueries({
            queryKey: queryKeys.vault.items(userId),
          }),
          queryClient.invalidateQueries({ queryKey: queryKeys.vault.totp() }),
          queryClient.invalidateQueries({
            queryKey: queryKeys.vault.credentials(),
          }),
          queryClient.invalidateQueries({ queryKey: queryKeys.vault.notes() }),
        ]);
        toast.success(t("safe_vault_sync_done"));
        const [exported, prompted] = await Promise.all([
          getSecureItem(recoveryKitExportedKey(orgId, userId)),
          getSecureItem(recoveryKitPromptedKey(orgId, userId)),
        ]);
        if (!exported && !prompted) {
          await setSecureItem(recoveryKitPromptedKey(orgId, userId), "1");
          Alert.alert(
            isArabic
              ? "أنشئ عدة الاستعادة الطارئة"
              : "Create Emergency Recovery Kit",
            isArabic
              ? "تمت مزامنة خزنتك المشفّرة بنجاح. بدون تصدير عدة الاستعادة، لن تتمكن من استعادة خزنتك على جهاز آخر إذا فقدت هذا الجهاز."
              : "Your encrypted vault is synced. Without exporting a Recovery Kit, you will not be able to restore your vault on another device if you lose this one.",
            [
              {
                text: isArabic ? "لاحقًا" : "Later",
                style: "cancel",
              },
              {
                text: isArabic ? "أنشئ الآن" : "Create Now",
                onPress: () => router.push("/(app)/profile/security" as never),
              },
            ],
          );
        }
      } catch (err) {
        toast.error(err instanceof Error ? err.message : t("common_error"));
      } finally {
        setIsSyncing(false);
      }
    })();
  }, [
    isArabic,
    isAuthenticated,
    isSyncing,
    orgId,
    queryClient,
    router,
    t,
    toast,
    userId,
  ]);

  const copyValue = useCallback(
    async (value: string) => {
      try {
        if (
          Platform.OS === "web" &&
          typeof navigator !== "undefined" &&
          navigator.clipboard
        ) {
          await navigator.clipboard.writeText(value);
          toast.success(t("safe_vault_copied"));
          return;
        }
        if (requireOptionalNativeModule("ExpoClipboard")) {
          const Clipboard = await import("expo-clipboard");
          await Clipboard.setStringAsync(value);
          toast.success(t("safe_vault_copied"));
          return;
        }
      } catch {
        // Native clipboard module unavailable in current dev build
      }
      toast.info(value);
    },
    [t, toast],
  );

  const openSection = useCallback(
    async (target: VaultSection) => {
      if (!unlocked) {
        const ok = await authenticateVault(t("safe_vault_unlock_prompt"));
        if (!ok) return;
        setUnlocked(true);
      }
      setSearchQuery("");
      router.push(`/(app)/vault/${target}` as never);
    },
    [router, setUnlocked, t, unlocked],
  );

  const exportRecoveryKit = useCallback(
    async (params: {
      masterPassword: string;
      accountSecretKey?: Uint8Array | null;
    }): Promise<ExportedVaultRecoveryKit> => {
      if (!unlocked) {
        const ok = await authenticateVault(t("safe_vault_unlock_prompt"));
        if (!ok) throw new Error("Authentication required");
        setUnlocked(true);
      }
      const bundle = await getOrCreateVaultRootBundle();
      const kit = await exportVaultRootKitNative({
        bundle,
        masterPassword: params.masterPassword,
        accountSecretKey: params.accountSecretKey,
        orgId,
        userId,
      });
      await setSecureItem(recoveryKitExportedKey(orgId, userId), "1");
      return kit;
    },
    [orgId, setUnlocked, t, unlocked, userId],
  );

  const restoreFromRecoveryKit = useCallback(
    async (params: {
      recoveryEnvelopeB64: string;
      masterPassword: string;
      accountSecretKey?: Uint8Array | null;
      vaultId: string;
      keyVersion: number;
    }) => {
      setIsSyncing(true);
      try {
        const outcome = await restoreVaultFromRecoveryKit({
          ...params,
          orgId,
          userId,
        });
        await setSecureItem(recoveryKitExportedKey(orgId, userId), "1");
        await Promise.all([
          queryClient.invalidateQueries({
            queryKey: queryKeys.vault.items(userId),
          }),
          queryClient.invalidateQueries({ queryKey: queryKeys.vault.totp() }),
          queryClient.invalidateQueries({
            queryKey: queryKeys.vault.credentials(),
          }),
          queryClient.invalidateQueries({ queryKey: queryKeys.vault.notes() }),
        ]);
        toast.success(t("safe_vault_sync_done"));
        return outcome;
      } finally {
        setIsSyncing(false);
      }
    },
    [orgId, queryClient, t, toast, userId],
  );

  useEffect(() => {
    if (!params.create || !params.ts) return;
    if (options?.section === "totp") {
      queueMicrotask(() => void openTotpScanner());
    } else if (options?.section === "notes") {
      if (!unlocked) {
        void authenticateVault(t("safe_vault_unlock_prompt")).then((ok) => {
          if (ok) {
            setUnlocked(true);
            setAddingNote(true);
          }
        });
      } else {
        queueMicrotask(() => setAddingNote(true));
      }
    }
  }, [
    options?.section,
    openTotpScanner,
    params.create,
    params.ts,
    setUnlocked,
    t,
    unlocked,
  ]);

  return {
    openSection,
    counts: {
      passwords: (credentialsQuery.data ?? []).length,
      totp: (totpQuery.data ?? []).length,
      notes: (notesQuery.data ?? []).length,
      healthScore: health.score,
    },
    searchQuery,
    setSearchQuery,
    nowMs,
    scannerOpen,
    openTotpScanner,
    openServiceScanner,
    closeScanner,
    handleScannedQr,
    totpItems,
    removeTotp,
    unlocked,
    unlockVault,
    lockVault,
    creds,
    addingCred,
    setAddingCred,
    service,
    setService,
    domain,
    setDomain,
    username,
    setUsername,
    password,
    setPassword,
    generatePassword,
    isStrongPassword,
    saveCredential,
    removeCredential,
    notes,
    addingNote,
    setAddingNote,
    noteTitle,
    setNoteTitle,
    noteContent,
    setNoteContent,
    saveNote,
    removeNote,
    health,
    isAuthenticated,
    isSyncing,
    syncCloudVault,
    exportRecoveryKit,
    restoreFromRecoveryKit,
    copyValue,
  };
}
