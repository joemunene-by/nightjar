import "@fontsource/ibm-plex-sans/latin-400.css";
import "@fontsource/ibm-plex-sans/latin-500.css";
import "@fontsource/ibm-plex-sans/latin-600.css";
import "@fontsource/ibm-plex-mono/latin-400.css";
import "@fontsource/ibm-plex-mono/latin-500.css";
import "./tokens.css";
import "./styles.css";

import { render } from "preact";
import type { ComponentChildren } from "preact";
import { useEffect, useState } from "preact/hooks";
import { api, getToken, onUnauthorized, setToken } from "./api";
import { IconAlerts, IconHosts, IconMoon, IconRules, IconSignOut, IconSun, Mark } from "./icons";
import { clearCache, navigate, readPref, useResource, useRoute, writePref } from "./lib";
import { AlertDetailPage } from "./pages/AlertDetail";
import { AlertsPage } from "./pages/Alerts";
import { HostDetailPage } from "./pages/HostDetail";
import { HostsPage } from "./pages/Hosts";
import { RulesPage } from "./pages/Rules";
import { SignIn } from "./pages/SignIn";
import { EmptyState, Link } from "./ui";

type Theme = "light" | "dark" | null;

function applyTheme(t: Theme) {
  if (t) document.documentElement.dataset.theme = t;
  else delete document.documentElement.dataset.theme;
}

function systemDark() {
  return window.matchMedia("(prefers-color-scheme: dark)").matches;
}

function App() {
  const [token, setTok] = useState(getToken());
  const [expired, setExpired] = useState(false);
  const route = useRoute();

  useEffect(() => {
    onUnauthorized(() => {
      setToken(null);
      clearCache();
      setExpired(true);
      setTok(null);
    });
  }, []);

  if (!token) {
    return (
      <SignIn
        expired={expired}
        onSignedIn={(t) => {
          setToken(t);
          setExpired(false);
          setTok(t);
          if (route.path === "/" || route.path === "/signin") navigate("/alerts", true);
        }}
      />
    );
  }

  return (
    <Shell
      path={route.path}
      onSignOut={() => {
        setToken(null);
        clearCache();
        setTok(null);
      }}
    >
      <Page path={route.path} />
    </Shell>
  );
}

function Page({ path }: { path: string }) {
  const parts = path.split("/").filter(Boolean).map(decodeURIComponent);
  if (parts.length === 0) {
    navigate("/alerts", true);
    return null;
  }
  const [section, id] = parts;
  if (section === "alerts" && !id) return <AlertsPage />;
  if (section === "alerts" && id) return <AlertDetailPage id={id} key={id} />;
  if (section === "hosts" && !id) return <HostsPage />;
  if (section === "hosts" && id) return <HostDetailPage host={id} key={id} />;
  if (section === "rules") return <RulesPage />;
  return (
    <div class="page">
      <EmptyState title="There is no page at this address.">
        <Link href="/alerts">Go to the alert queue</Link>
      </EmptyState>
    </div>
  );
}

const NAV = [
  { href: "/alerts", label: "Alerts", icon: IconAlerts },
  { href: "/hosts", label: "Hosts", icon: IconHosts },
  { href: "/rules", label: "Rules", icon: IconRules },
];

function Shell({ path, children, onSignOut }: { path: string; children: ComponentChildren; onSignOut: () => void }) {
  const [theme, setTheme] = useState<Theme>(readPref("nightjar.theme") as Theme);
  const hosts = useResource("hosts", api.hosts, 30000);
  const openAlerts = hosts.data?.reduce((n, h) => n + h.open_alerts, 0);

  useEffect(() => applyTheme(theme), [theme]);

  const isDark = theme ? theme === "dark" : systemDark();
  const toggleTheme = () => {
    const next: Theme = isDark ? "light" : "dark";
    const value = (next === "dark") === systemDark() ? null : next;
    writePref("nightjar.theme", value);
    setTheme(value);
  };

  const navLinks = NAV.map((n) => {
    const active = path === n.href || path.startsWith(`${n.href}/`);
    const Icon = n.icon;
    return (
      <Link href={n.href} class={`nav-link${active ? " active" : ""}`} key={n.href}>
        <Icon />
        <span>{n.label}</span>
        {n.href === "/alerts" && openAlerts !== undefined && openAlerts > 0 && (
          <span class="nav-count num" title={`${openAlerts} open alerts`}>
            {openAlerts}
          </span>
        )}
      </Link>
    );
  });

  return (
    <div class="shell">
      <aside class="sidebar">
        <div class="sidebar-inner">
        <div class="brand">
          <Mark />
          <span>Nightjar</span>
        </div>
        <nav class="nav" aria-label="Main">
          {navLinks}
        </nav>
        <div class="sidebar-foot">
          <button type="button" class="nav-link" onClick={toggleTheme}>
            {isDark ? <IconSun /> : <IconMoon />}
            <span>{isDark ? "Light theme" : "Dark theme"}</span>
          </button>
          <div class="account">
            <div class="account-text">
              <span class="account-name">Admin session</span>
              <span class="account-meta mono">{location.host}</span>
            </div>
            <button type="button" class="icon-btn" onClick={onSignOut} aria-label="Sign out" title="Sign out">
              <IconSignOut />
            </button>
          </div>
        </div>
        </div>
      </aside>
      <header class="topbar">
        <div class="topbar-row">
          <div class="brand">
            <Mark />
            <span>Nightjar</span>
          </div>
          <div class="topbar-actions">
            <button type="button" class="icon-btn" onClick={toggleTheme} aria-label={isDark ? "Use light theme" : "Use dark theme"}>
              {isDark ? <IconSun /> : <IconMoon />}
            </button>
            <button type="button" class="icon-btn" onClick={onSignOut} aria-label="Sign out">
              <IconSignOut />
            </button>
          </div>
        </div>
        <nav class="tabs" aria-label="Main">
          {navLinks}
        </nav>
      </header>
      <main class="main">{children}</main>
    </div>
  );
}

const saved = readPref("nightjar.theme");
if (saved === "light" || saved === "dark") applyTheme(saved);

render(<App />, document.getElementById("app")!);
