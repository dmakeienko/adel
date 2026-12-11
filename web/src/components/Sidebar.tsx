import { useEffect, useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import { User, Users, UsersRound, Lock, LogOut } from 'lucide-react';
import api from '../services/api';
import { useAuth } from '../contexts/AuthContext';
import { useNotification } from '../contexts/NotificationContext';
import { Separator } from '@/components/ui/separator';
import { Avatar, AvatarFallback } from '@/components/ui/avatar';

export function Sidebar() {
  const { user, logout, isAuthenticated, canBrowseDirectory, isLead } = useAuth();
  const { showNotification } = useNotification();
  const navigate = useNavigate();
  const [version, setVersion] = useState<string | null>(null);

  // Fetched once per mount; /health is public, so this works regardless of session state.
  useEffect(() => {
    let cancelled = false;
    api.getVersion().then((v) => {
      if (!cancelled) {
        setVersion(v);
      }
    });
    return () => {
      cancelled = true;
    };
  }, []);

  if (!isAuthenticated || !user) {
    return null;
  }

  const handleLogout = async () => {
    await logout();
    showNotification('You have been logged out successfully', 'info');
    navigate('/');
  };

  const initials =
    (user.givenName?.charAt(0) || user.sAMAccountName.charAt(0)) +
    (user.sn?.charAt(0) || '');

  return (
    <aside className="fixed top-0 left-0 w-64 h-screen flex flex-col bg-sidebar py-6 px-4 overflow-y-auto border-r border-sidebar-border">
      {/* Logo */}
      <div className="flex items-center justify-center px-2 mb-8">
        <img src="/logo.svg" alt="ADEL" className="w-24 h-24" />
      </div>

      {/* Nav */}
      <nav className="flex-1 flex flex-col gap-1">
        <NavLink
          to={`/user/${user.sAMAccountName}`}
          className={({ isActive }) =>
            `flex items-center gap-3 px-4 py-3 text-sm font-medium transition-colors no-underline ${
              isActive
                ? 'bg-sidebar-accent text-sidebar-foreground'
                : 'text-sidebar-foreground/70 hover:bg-sidebar-accent/50 hover:text-sidebar-foreground'
            }`
          }
        >
          <User className="w-5 h-5 shrink-0" />
          My Account
        </NavLink>

        {/* Only leads and PMs have a team, so the tab is hidden for everyone else
            rather than leading to an empty page. */}
        {isLead && (
          <NavLink
            to="/team"
            className={({ isActive }) =>
              `flex items-center gap-3 px-4 py-3 text-sm font-medium transition-colors no-underline ${
                isActive
                  ? 'bg-sidebar-accent text-sidebar-foreground'
                  : 'text-sidebar-foreground/70 hover:bg-sidebar-accent/50 hover:text-sidebar-foreground'
              }`
            }
          >
            <UsersRound className="w-5 h-5 shrink-0" />
            Team
          </NavLink>
        )}

        {/* Group browsing hits the same gated endpoints as search, so users without
            that permission are not offered a tab that can only fail. */}
        {canBrowseDirectory && (
          <NavLink
            to="/groups"
            className={({ isActive }) =>
              `flex items-center gap-3 px-4 py-3 text-sm font-medium transition-colors no-underline ${
                isActive
                  ? 'bg-sidebar-accent text-sidebar-foreground'
                  : 'text-sidebar-foreground/70 hover:bg-sidebar-accent/50 hover:text-sidebar-foreground'
              }`
            }
          >
            <Users className="w-5 h-5 shrink-0" />
            Groups
          </NavLink>
        )}

        <NavLink
          to="/change-password"
          className={({ isActive }) =>
            `flex items-center gap-3 px-4 py-3 text-sm font-medium transition-colors no-underline ${
              isActive
                ? 'bg-sidebar-accent text-sidebar-foreground'
                : 'text-sidebar-foreground/70 hover:bg-sidebar-accent/50 hover:text-sidebar-foreground'
            }`
          }
        >
          <Lock className="w-5 h-5 shrink-0" />
          Change My Password
        </NavLink>

        <button
          className="flex items-center gap-3 px-4 py-3 w-full text-sm font-medium transition-colors text-sidebar-foreground/70 hover:bg-sidebar-accent/50 hover:text-sidebar-foreground mt-auto"
          onClick={handleLogout}
        >
          <LogOut className="w-5 h-5 shrink-0" />
          Log Out
        </button>
      </nav>

      <Separator className="bg-sidebar-border my-4" />

      {/* User info */}
      <div className="flex items-center gap-3 px-4 py-3 bg-sidebar-accent/50 rounded-lg">
        <Avatar className="w-10 h-10 shrink-0">
          <AvatarFallback className="font-semibold text-sm uppercase">
            {initials}
          </AvatarFallback>
        </Avatar>
        <div className="flex flex-col overflow-hidden">
          <span className="text-sidebar-foreground text-sm font-medium truncate">
            {user.displayName || user.sAMAccountName}
          </span>
          <span className="text-sidebar-foreground/60 text-xs truncate">{user.mail}</span>
        </div>
      </div>

      {/* Product version */}
      {version && (
        <div className="px-4 pt-3 text-left text-xs text-sidebar-foreground/50">
          ADEL v{version}
        </div>
      )}
      <a
        href="https://github.com/dmakeienko/adel/blob/main/CHANGELOG.md"
        target="_blank"
        rel="noopener noreferrer"
        className="mx-4 mt-1 inline-flex w-fit items-center gap-1.5 text-xs text-sidebar-foreground/50 hover:text-sidebar-foreground transition-colors"
      >
        <svg viewBox="0 0 16 16" width="12" height="12" fill="currentColor" aria-hidden="true">
          <path d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82a7.6 7.6 0 0 1 4 0c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8z" />
        </svg>
        Changelog
      </a>
    </aside>
  );
}
