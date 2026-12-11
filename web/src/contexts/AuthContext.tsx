import {
  createContext,
  useContext,
  useState,
  useEffect,
  useCallback,
  type ReactNode,
} from 'react';
import axios from 'axios';
import type { User, LoginRequest } from '../types';
import api from '../services/api';

interface AuthContextType {
  user: User | null;
  isAuthenticated: boolean;
  isLoading: boolean;
  /**
   * Whether the current session may use the search endpoint. Defaults to false
   * until the session is loaded so search controls never flash for a user who is
   * not permitted to use them. The server-side check is the real enforcement.
   */
  canSearch: boolean;
  /** Whether to show search fields and the Groups tab (unrestricted search or group management). */
  canBrowseDirectory: boolean;
  /** Whether the current session may reset passwords for directory users. */
  canResetPassword: boolean;
  /**
   * Whether the current session may add and remove group members from the Groups tab.
   * Controls visibility only; the server re-checks on every change.
   */
  canManageGroupMembers: boolean;
  /**
   * Wildcard identifiers of the groups this user leads, empty for a non-lead. Drives
   * whether the Team tab is offered; the server re-derives the scope on every request.
   */
  leadGroups: string[];
  isLead: boolean;
  login: (credentials: LoginRequest) => Promise<{ success: boolean; message?: string; status?: number }>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<void>;
}

const AuthContext = createContext<AuthContextType | undefined>(undefined);

interface AuthProviderProps {
  children: ReactNode;
}

export function AuthProvider({ children }: AuthProviderProps) {
  const [user, setUser] = useState<User | null>(null);
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isLoading, setIsLoading] = useState(true);
  const [canSearch, setCanSearch] = useState(false);
  const [canBrowseDirectory, setCanBrowseDirectory] = useState(false);
  const [canResetPassword, setCanResetPassword] = useState(false);
  const [canManageGroupMembers, setCanManageGroupMembers] = useState(false);
  const [leadGroups, setLeadGroups] = useState<string[]>([]);

  const refreshSearchPermission = useCallback(async () => {
    try {
      const info = await api.getSessionInfo();
      setCanSearch(info?.canSearch ?? false);
      setCanBrowseDirectory(info?.canBrowseDirectory ?? false);
      setCanResetPassword(info?.canResetPassword ?? false);
      setCanManageGroupMembers(info?.canManageGroupMembers ?? false);
      setLeadGroups(info?.lead_group_membership ?? []);
    } catch {
      setCanSearch(false);
      setCanBrowseDirectory(false);
      setCanResetPassword(false);
      setCanManageGroupMembers(false);
      setLeadGroups([]);
    }
  }, []);

  const refreshUser = useCallback(async () => {
    if (!api.getSessionId()) {
      setUser(null);
      setCanSearch(false);
      setCanBrowseDirectory(false);
      setCanResetPassword(false);
      setCanManageGroupMembers(false);
      setLeadGroups([]);
      setIsLoading(false);
      return;
    }

    try {
      const response = await api.getCurrentUser();
      if (response.success && response.user) {
        setUser(response.user);
        setIsAuthenticated(true);
        await refreshSearchPermission();
      } else {
        setUser(null);
        setIsAuthenticated(false);
        setCanSearch(false);
        setCanBrowseDirectory(false);
        setCanResetPassword(false);
        setCanManageGroupMembers(false);
        setLeadGroups([]);
        api.setSessionId(null);
      }
    } catch (error) {
      setUser(null);
      setIsAuthenticated(false);
      setCanSearch(false);
      setCanBrowseDirectory(false);
      setCanResetPassword(false);
      setCanManageGroupMembers(false);
      setLeadGroups([]);
      // Only the server saying the session is gone ends it. A network blip, a 5xx or a
      // pod rollout keeps the stored ID, so reloading once the server answers again
      // resumes the session instead of forcing a fresh sign-in.
      if (axios.isAxiosError(error) && error.response?.status === 401) {
        api.setSessionId(null);
      }
    } finally {
      setIsLoading(false);
    }
  }, [refreshSearchPermission]);

  useEffect(() => {
    refreshUser();
  }, [refreshUser]);

  const login = async (
    credentials: LoginRequest
  ): Promise<{ success: boolean; message?: string; status?: number }> => {
    const response = await api.login(credentials);
    if (response.success) {
      setUser(response.user ?? null);
      setIsAuthenticated(true);
      await refreshSearchPermission();
      return { success: true };
    }
    return { success: false, message: response.message, status: response.status };
  };

  const logout = async () => {
    try {
      await api.logout();
    } catch {
      // Ignore logout errors
    } finally {
      setUser(null);
      setIsAuthenticated(false);
      setCanSearch(false);
      setCanBrowseDirectory(false);
      setCanResetPassword(false);
      setCanManageGroupMembers(false);
      setLeadGroups([]);
      api.setSessionId(null);
    }
  };

  return (
    <AuthContext.Provider
      value={{
        user,
        isAuthenticated,
        isLoading,
        canSearch,
        canBrowseDirectory,
        canResetPassword,
        canManageGroupMembers,
        leadGroups,
        isLead: leadGroups.length > 0,
        login,
        logout,
        refreshUser,
      }}
    >
      {children}
    </AuthContext.Provider>
  );
}

// eslint-disable-next-line react-refresh/only-export-components
export function useAuth() {
  const context = useContext(AuthContext);
  if (context === undefined) {
    throw new Error('useAuth must be used within an AuthProvider');
  }
  return context;
}
