import { Plus, Trash } from "@safe/icons/native";
import React from "react";
import { Pressable, ScrollView, TextInput, View } from "react-native";
import { Header } from "@/components/header";
import { Button } from "@/components/ui/button";
import {
  Drawer,
  DrawerContent,
  DrawerFooter,
  DrawerHeader,
  DrawerScrollView,
  DrawerTitle,
} from "@/components/ui/drawer";
import { SearchInput } from "@/components/ui/search-input";
import { Text } from "@/components/ui/text";
import { useVaultShield } from "@/hooks/queries";
import { useScreenCaptureGuard } from "@/hooks/use-screen-capture-guard";
import { useTheme } from "@/hooks/use-theme";
import { useI18n } from "@/lib/i18n";

export default function VaultNotesScreen() {
  const { isArabic, t } = useI18n();
  const theme = useTheme();
  const {
    searchQuery,
    setSearchQuery,
    notes,
    addingNote,
    setAddingNote,
    noteTitle,
    setNoteTitle,
    noteContent,
    setNoteContent,
    saveNote,
    removeNote,
    copyValue,
  } = useVaultShield({ section: "notes" });

  useScreenCaptureGuard(true, "vault-notes");

  return (
    <View
      className="flex-1 bg-background"
      style={{ direction: isArabic ? "rtl" : "ltr" }}
    >
      <Header title={t("safe_pass_private_info")} showBack />

      <ScrollView
        className="flex-1 px-5"
        contentContainerStyle={{ paddingBottom: 44 }}
        contentContainerClassName="w-full max-w-xl self-center gap-3 pt-2"
      >
        <SearchInput
          value={searchQuery}
          onChangeText={setSearchQuery}
          placeholder={t("safe_vault_search_placeholder")}
        />

        <Button
          variant="secondary"
          onPress={() => setAddingNote(true)}
          className="gap-2"
        >
          <Plus size={18} color={theme.text} />
          <Text className="text-sm font-semibold text-foreground">
            {t("safe_vault_add_note")}
          </Text>
        </Button>

        {notes.length === 0 ? (
          <Text className="py-10 text-center text-sm text-muted-foreground">
            {t("safe_vault_notes_empty")}
          </Text>
        ) : (
          notes.map((n) => (
            <Pressable
              key={n.id}
              onPress={() => void copyValue(n.content)}
              className="flex-row items-center justify-between rounded-2xl bg-surface px-4 py-4 active:opacity-80"
            >
              <View className="flex-1 gap-1">
                <Text className="text-sm font-semibold text-foreground">
                  {n.title}
                </Text>
                <Text
                  numberOfLines={2}
                  className="text-xs text-muted-foreground"
                >
                  {n.content}
                </Text>
              </View>
              <Pressable
                onPress={() => void removeNote(n.id)}
                className="p-1"
              >
                <Trash size={16} color={theme.textMuted} />
              </Pressable>
            </Pressable>
          ))
        )}
      </ScrollView>

      <Drawer visible={addingNote} onClose={() => setAddingNote(false)}>
        <DrawerContent>
          <DrawerHeader>
            <DrawerTitle>{t("safe_vault_add_note")}</DrawerTitle>
          </DrawerHeader>
          <DrawerScrollView>
            <View className="gap-3 pb-4">
              <TextInput
                value={noteTitle}
                onChangeText={setNoteTitle}
                placeholder={t("safe_vault_note_title")}
                placeholderTextColor={theme.textMuted}
                className="rounded-xl bg-surface px-3.5 py-3 text-sm text-foreground"
              />
              <TextInput
                multiline
                value={noteContent}
                onChangeText={setNoteContent}
                placeholder={t("safe_vault_note_content")}
                placeholderTextColor={theme.textMuted}
                className="min-h-28 rounded-xl bg-surface px-3.5 py-3 text-sm text-foreground"
                textAlignVertical="top"
              />
            </View>
          </DrawerScrollView>
          <DrawerFooter>
            <Button onPress={() => void saveNote()}>
              <Text className="text-sm font-semibold text-primary-foreground">
                {t("safe_vault_save")}
              </Text>
            </Button>
          </DrawerFooter>
        </DrawerContent>
      </Drawer>
    </View>
  );
}
