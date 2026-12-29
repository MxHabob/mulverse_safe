import React, { createContext, useContext, useState } from "react";
import { useAuth } from "@/lib/api";

interface EffectiveContextValue {
  activeOrgId: string;
  activeUserId: string;
  activeRole: string;
  activeLocale: "ar" | "en";
  setActiveLocale: (locale: "ar" | "en") => void;
}

const EffectiveContext = createContext<EffectiveContextValue | null>(null);

export function EffectiveContextProvider({
  children,
}: {
  children: React.ReactNode;
}) {
  const { orgId, userId, role } = useAuth();
  const [activeLocale, setActiveLocale] = useState<"ar" | "en">("ar");

  return (
    <EffectiveContext.Provider
      value={{
        activeOrgId: orgId,
        activeUserId: userId,
        activeRole: role,
        activeLocale,
        setActiveLocale,
      }}
    >
      {children}
    </EffectiveContext.Provider>
  );
}

export function useEffectiveContext(): EffectiveContextValue {
  const ctx = useContext(EffectiveContext);
  if (!ctx) {
    throw new Error(
      "useEffectiveContext must be used within EffectiveContextProvider",
    );
  }
  return ctx;
}
