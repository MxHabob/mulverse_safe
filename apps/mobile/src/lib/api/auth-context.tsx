import {
  unwrap,
  type AuthSessionResponse,
  type EmailCodeResponse,
} from "@safe/sdk";
import React, {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import { api, setApiAccessToken } from "./client";
import { emitSessionEnded } from "./session-events";
import {
  deleteSecureItem,
  getSecureItem,
  setSecureItem,
  STORAGE_KEYS,
} from "./storage";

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
    refreshToken?: string;
    userId: string;
    orgId: string;
    role?: string;
    displayName?: string;
    email?: string;
    deployment?: SelectedDeployment | null;
  }) => void;
  loginWithCredentials: (
    email: string,
    password: string,
  ) => Promise<AuthSessionResponse>;
  registerAccount: (params: {
    email: string;
    password: string;
    displayName: string;
    organizationName: string;
  }) => Promise<AuthSessionResponse>;
  requestEmailCode: (email: string) => Promise<EmailCodeResponse>;
  verifyEmailCode: (params: {
    email: string;
    code: string;
    displayName?: string;
    organizationName?: string;
  }) => Promise<AuthSessionResponse>;
  createOrganization: (name: string) => Promise<AuthSessionResponse>;
  switchOrganization: (organizationId: string) => Promise<AuthSessionResponse>;
  signOut: () => void;
}

const AuthContext = createContext<AuthContextValue | null>(null);

const GUEST_STATE: AuthState = {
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
};

export function AuthProvider({ children }: { children: React.ReactNode }) {
  const [state, setState] = useState<AuthState>({
    ...GUEST_STATE,
    isInitializing: true,
  });

  useEffect(() => {
    let mounted = true;
    void (async () => {
      try {
        const [token, userJson] = await Promise.all([
          getSecureItem(STORAGE_KEYS.TOKEN),
          getSecureItem(STORAGE_KEYS.USER),
        ]);
        if (!mounted) return;
        if (token && userJson) {
          const parsed = JSON.parse(userJson) as AuthUser;
          setApiAccessToken(token);
          setState({
            isAuthenticated: true,
            isLoading: false,
            isInitializing: false,
            requiresMfaEnrollment: false,
            token,
            user: parsed,
            userId: parsed.id,
            orgId: parsed.organization_id,
            role: parsed.role,
            displayName: parsed.name,
            selectedInstitution: null,
          });
          return;
        }
      } catch {
        // Fallback to guest mode if stored session cannot be parsed
      }
      if (mounted) {
        setState(GUEST_STATE);
      }
    })();
    return () => {
      mounted = false;
    };
  }, []);

  const persistSession = useCallback(
    async (token: string, refreshToken: string | undefined, user: AuthUser) => {
      const writes: Promise<void>[] = [
        setSecureItem(STORAGE_KEYS.TOKEN, token),
        setSecureItem(STORAGE_KEYS.USER, JSON.stringify(user)),
      ];
      if (refreshToken) {
        writes.push(setSecureItem(STORAGE_KEYS.REFRESH_TOKEN, refreshToken));
      }
      await Promise.all(writes);
    },
    [],
  );

  const signIn = useCallback(
    ({
      token,
      refreshToken,
      userId,
      orgId,
      role = "member",
      displayName = "Mulverse Safe",
      email,
      deployment = null,
    }: {
      token: string;
      refreshToken?: string;
      userId: string;
      orgId: string;
      role?: string;
      displayName?: string;
      email?: string;
      deployment?: SelectedDeployment | null;
    }) => {
      setApiAccessToken(token);
      const user: AuthUser = {
        id: userId,
        org_id: orgId,
        organization_id: orgId,
        name: displayName,
        email,
        role,
      };
      void persistSession(token, refreshToken, user);
      setState({
        isAuthenticated: true,
        isLoading: false,
        isInitializing: false,
        requiresMfaEnrollment: false,
        token,
        user,
        userId,
        orgId,
        role,
        displayName,
        selectedInstitution: deployment,
      });
    },
    [persistSession],
  );

  const applySdkSession = useCallback(
    (session: AuthSessionResponse): AuthSessionResponse => {
      signIn({
        token: session.access_token,
        refreshToken: session.refresh_token,
        userId: session.user_id,
        orgId: session.organization_id,
        role: session.role,
        displayName: session.display_name,
        email: session.email,
      });
      return session;
    },
    [signIn],
  );

  const loginWithCredentials = useCallback(
    async (email: string, password: string) => {
      const session = await unwrap(
        api.login({ body: { email: email.trim(), password } }),
      );
      return applySdkSession(session as AuthSessionResponse);
    },
    [applySdkSession],
  );

  const registerAccount = useCallback(
    async ({
      email,
      password,
      displayName,
      organizationName,
    }: {
      email: string;
      password: string;
      displayName: string;
      organizationName: string;
    }) => {
      const session = await unwrap(
        api.register({
          body: {
            email: email.trim(),
            password,
            display_name: displayName.trim(),
            organization_name: organizationName.trim(),
          },
        }),
      );
      return applySdkSession(session as AuthSessionResponse);
    },
    [applySdkSession],
  );

  const requestEmailCode = useCallback(async (email: string) => {
    return unwrap(
      api.requestEmailCode({ body: { email: email.trim().toLowerCase() } }),
    );
  }, []);

  const verifyEmailCode = useCallback(
    async ({
      email,
      code,
      displayName,
      organizationName,
    }: {
      email: string;
      code: string;
      displayName?: string;
      organizationName?: string;
    }) => {
      const session = await unwrap(
        api.verifyEmailCode({
          body: {
            email: email.trim().toLowerCase(),
            code: code.trim(),
            display_name: displayName ?? null,
            organization_name: organizationName ?? null,
          },
        }),
      );
      return applySdkSession(session as AuthSessionResponse);
    },
    [applySdkSession],
  );

  const createOrganization = useCallback(
    async (name: string) => {
      const session = await unwrap(
        api.createOrganization({ body: { name: name.trim() } }),
      );
      return applySdkSession(session as AuthSessionResponse);
    },
    [applySdkSession],
  );

  const switchOrganization = useCallback(
    async (organizationId: string) => {
      const session = await unwrap(
        api.switchOrganization({ body: { organization_id: organizationId } }),
      );
      return applySdkSession(session as AuthSessionResponse);
    },
    [applySdkSession],
  );

  const signOut = useCallback(() => {
    const prevOrg = state.orgId;
    const prevUser = state.userId;
    if (state.token) {
      void api.logout().catch(() => {});
    }
    setApiAccessToken(null);
    void Promise.all([
      deleteSecureItem(STORAGE_KEYS.TOKEN),
      deleteSecureItem(STORAGE_KEYS.REFRESH_TOKEN),
      deleteSecureItem(STORAGE_KEYS.USER),
    ]);
    setState(GUEST_STATE);
    emitSessionEnded({ orgId: prevOrg, userId: prevUser });
  }, [state.orgId, state.token, state.userId]);

  return (
    <AuthContext.Provider
      value={{
        ...state,
        signIn,
        loginWithCredentials,
        registerAccount,
        requestEmailCode,
        verifyEmailCode,
        createOrganization,
        switchOrganization,
        signOut,
      }}
    >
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
