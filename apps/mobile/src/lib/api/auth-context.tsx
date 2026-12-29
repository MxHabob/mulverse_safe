import React, { createContext, useCallback, useContext, useState } from "react";
import { emitSessionEnded } from "./session-events";
import { setApiAccessToken } from "./client";

export interface SelectedDeployment {
  deployment_id: string;
  name: string;
  base_url: string;
  endpoint_url: string;
}

export interface AuthUser {
  id: string;
  org_id: string;
  organization_id: string;
  name: string;
  email?: string;
  role: string;
}

export interface AuthState {
  isAuthenticated: boolean;
  isLoading: boolean;
  isInitializing: boolean;
  requiresMfaEnrollment: boolean;
  token: string | null;
  user: AuthUser | null;
  userId: string;
  orgId: string;
  role: string;
  displayName: string;
  selectedInstitution: SelectedDeployment | null;
}

interface AuthContextValue extends AuthState {
  signIn: (params: {
    token: string;
    userId: string;
    orgId: string;
    role?: string;
    displayName?: string;
    deployment?: SelectedDeployment | null;
  }) => void;
  signOut: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<AuthState>({
    isAuthenticated: false,
    isLoading: false,
    isInitializing: false,
    requiresMfaEnrollment: false,
    token: null,
    user: null,
    userId: "guest",
    orgId: "local",
    role: "member",
    displayName: "Mulverse Safe",
    selectedInstitution: null,
  });

  const signIn = useCallback(
    ({
      token,
      userId,
      orgId,
      role = "member",
      displayName = "Mulverse Safe",
      deployment = null,
    }: {
      token: string;
      userId: string;
      orgId: string;
      role?: string;
      displayName?: string;
      deployment?: SelectedDeployment | null;
    }) => {
      setApiAccessToken(token);
      setState({
        isAuthenticated: true,
        isLoading: false,
        isInitializing: false,
        requiresMfaEnrollment: false,
        token,
        user: {
          id: userId,
          org_id: orgId,
          organization_id: orgId,
          name: displayName,
          role,
        },
        userId,
        orgId,
        role,
        displayName,
        selectedInstitution: deployment,
      });
    },
    [],
  );

  const signOut = useCallback(() => {
    const prevOrg = state.orgId;
    const prevUser = state.userId;
    setApiAccessToken(null);
    setState({
      isAuthenticated: false,
      isLoading: false,
      isInitializing: false,
      requiresMfaEnrollment: false,
      token: null,
      user: null,
      userId: "guest",
      orgId: "local",
      role: "member",
      displayName: "Mulverse Safe",
      selectedInstitution: null,
    });
    emitSessionEnded({ orgId: prevOrg, userId: prevUser });
  }, [state.orgId, state.userId]);

  return (
    <AuthContext.Provider value={{ ...state, signIn, signOut }}>
      {children}
    </AuthContext.Provider>
  );
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error("useAuth must be used within AuthProvider");
  }
  return ctx;
}
