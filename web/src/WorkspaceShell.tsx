import {
  Activity, AppWindow, Boxes, Bug, ChevronRight, CircleAlert, ClipboardList,
  CloudCog, Gauge, GitBranch, LayoutDashboard, Menu, Moon, Mountain, Network,
  PanelLeftClose, PanelLeftOpen, RefreshCw, Sun, UserRound, Waypoints, X,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { AI_APPLICATION_DISCOVERY_LABEL, type Page } from "./navigation";
import type { Theme } from "./theme";

const pages: Record<Page, [string, LucideIcon]> = {
  dashboard: ["Overview", LayoutDashboard],
  connections: ["Connections", CloudCog],
  inventory: ["Inventory", Boxes],
  shadowAi: [AI_APPLICATION_DISCOVERY_LABEL, AppWindow],
  codeToCloud: ["Code to cloud", GitBranch],
  findings: ["Posture findings", CircleAlert],
  vulnerabilities: ["Vulnerabilities", Bug],
  issues: ["Issues & paths", Network],
  runtime: ["Runtime activity", Activity],
  detections: ["Detections", Gauge],
  investigations: ["Investigations", ClipboardList],
  sources: ["Sources & coverage", Waypoints],
  profile: ["Profile & organization", UserRound],
};

export function pageLabel(page: Page) {
  return pages[page][0];
}

const groups: { label: string; items: Page[] }[] = [
  { label: "Workspace", items: ["dashboard", "connections"] },
  { label: "Discover", items: ["inventory", "shadowAi", "codeToCloud"] },
  { label: "Assess", items: ["findings", "vulnerabilities", "issues"] },
  { label: "Monitor", items: ["runtime", "detections", "investigations"] },
  { label: "Manage", items: ["sources", "profile"] },
];

interface ShellProps {
  page: Page;
  onNavigate: (page: Page) => void;
  onRefresh: () => Promise<void>;
  loading: boolean;
  theme: Theme;
  onToggleTheme: () => void;
  accountControls?: ReactNode;
  children: ReactNode;
}

export function WorkspaceShell({
  page, onNavigate, onRefresh, loading, theme, onToggleTheme, accountControls, children,
}: ShellProps) {
  const [compact, setCompact] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [refreshing, setRefreshing] = useState(false);
  const menuButton = useRef<HTMLButtonElement>(null);
  const closeButton = useRef<HTMLButtonElement>(null);
  const toggleLabel = theme === "dark" ? "Switch to light theme" : "Switch to dark theme";
  const section = groups.find(({ items }) => items.includes(page))?.label;

  useEffect(() => {
    if (!menuOpen) return;
    const desktop = window.matchMedia("(min-width: 961px)");
    const close = () => setMenuOpen(false);
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") close();
    };
    closeButton.current?.focus();
    desktop.addEventListener("change", close);
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("popstate", close);
    return () => {
      desktop.removeEventListener("change", close);
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("popstate", close);
      menuButton.current?.focus({ preventScroll: true });
    };
  }, [menuOpen]);

  async function refresh() {
    setRefreshing(true);
    try {
      await onRefresh();
    } finally {
      setRefreshing(false);
    }
  }

  return (
    <div className="app-shell" data-compact={compact} data-menu-open={menuOpen}>
      {/* Shared app switcher paused; restore with the index.html script and CSS rail width. */}
      <aside className="sidebar" id="workspace-menu">
        <div className="brand">
          <span className="brand-mark"><Mountain size={24} aria-hidden /></span>
          <strong>Denali</strong>
          <button type="button" ref={closeButton} className="mobile-menu" onClick={() => setMenuOpen(false)} aria-label="Close menu"><X /></button>
        </div>
        <nav className="nav-stack" aria-label="Primary navigation">
          {groups.map(({ label, items }) => (
            <div className="nav-group" key={label}>
              {label !== "Workspace" && <p className="nav-heading">{label}</p>}
              {items.map((target) => {
                const [name, Icon] = pages[target];
                return (
                  <button key={target} type="button" className="nav-button" title={name} aria-label={name}
                    aria-current={page === target ? "page" : undefined}
                    onClick={() => { setMenuOpen(false); onNavigate(target); }}>
                    <Icon size={18} aria-hidden /><span>{name}</span>
                  </button>
                );
              })}
            </div>
          ))}
        </nav>
        <div className="sidebar-footer">
          <strong>Community Edition</strong>
          <span>Open source · Apache 2.0</span>
        </div>
      </aside>
      {menuOpen && <div className="sidebar-scrim" aria-hidden onClick={() => setMenuOpen(false)} />}

      <main className="main-shell" inert={menuOpen}>
        <header className="topbar">
          <button ref={menuButton} className="mobile-menu" aria-label="Open menu" aria-expanded={menuOpen}
            aria-controls="workspace-menu" onClick={() => setMenuOpen(true)}><Menu /></button>
          <button className="sidebar-toggle icon-button" aria-label={compact ? "Expand sidebar" : "Collapse sidebar"}
            aria-controls="workspace-menu" aria-expanded={!compact} onClick={() => setCompact(!compact)}>
            {compact ? <PanelLeftOpen /> : <PanelLeftClose />}
          </button>
          <div className="page-trail">
            <span>{section}</span><ChevronRight size={14} aria-hidden />
            <h1>{pageLabel(page)}</h1>
          </div>
          <div className="topbar-actions">
            <button className="icon-button refresh-button" aria-label="Refresh data" title="Refresh data"
              disabled={loading || refreshing} aria-busy={refreshing} onClick={refresh}>
              <RefreshCw className={refreshing ? "spin" : undefined} /><span>Refresh</span>
            </button>
            <button className="icon-button theme-toggle" title={toggleLabel} aria-label={toggleLabel}
              aria-pressed={theme === "dark"} onClick={onToggleTheme}>
              {theme === "dark" ? <Sun /> : <Moon />}
            </button>
            {accountControls && <div className="account-controls">{accountControls}</div>}
          </div>
        </header>
        <div className="workspace">{children}</div>
      </main>
    </div>
  );
}
