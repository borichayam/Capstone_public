"use client";

import { useEffect, useState } from "react";
import {
  Bell,
  ChevronDown,
  ChevronRight,
  ClipboardCheck,
  Home as HomeIcon,
  LogOut,
  Menu,
  MessageCircle,
  Settings as SettingsIcon,
  ShieldAlert,
  ShieldCheck,
  Smartphone,
  type LucideIcon,
} from "lucide-react";
import { ApiError, authApi, getToken, homesApi, setToken, usersApi } from "../lib/api";
import type { HomeResponse, UserResponse } from "../lib/types";
import { parentSection, type Route } from "../lib/routes";
import type { ChatTarget, PageCtx } from "../lib/app-ctx";
import { ErrorBlock, LoadingBlock } from "./ui/Shared";

import Auth from "./pages/Auth";
import Dashboard from "./pages/Dashboard";
import ScanPage from "./pages/ScanPage";
import Devices from "./pages/Devices";
import DeviceDetail from "./pages/DeviceDetail";
import Vulnerabilities from "./pages/Vulnerabilities";
import VulnerabilityDetail from "./pages/VulnerabilityDetail";
import Guides from "./pages/Guides";
import DeviceGuide from "./pages/DeviceGuide";
import ActionPlan from "./pages/ActionPlan";
import SettingsPage from "./pages/SettingsPage";
import Notifications from "./Notifications";
import Chat from "./Chat";

const NAV_ITEMS: { route: Route; label: string; icon: LucideIcon }[] = [
  { route: { name: "dashboard" }, label: "메인", icon: HomeIcon },
  { route: { name: "devices" }, label: "기기 관리", icon: Smartphone },
  { route: { name: "vulnerabilities" }, label: "보안 위험 분석", icon: ShieldAlert },
  { route: { name: "guides" }, label: "보안 가이드", icon: ClipboardCheck },
];

function breadcrumbFor(route: Route, go: (r: Route) => void) {
  const items: { label: string; onClick?: () => void }[] = [{ label: "우리 집" }];
  switch (route.name) {
    case "dashboard":
      items.push({ label: "메인" });
      break;
    case "scan":
      items.push({ label: "메인", onClick: () => go({ name: "dashboard" }) }, { label: "네트워크 스캔" });
      break;
    case "devices":
      items.push({ label: "기기 관리" });
      break;
    case "device":
      items.push({ label: "기기 관리", onClick: () => go({ name: "devices" }) }, { label: "기기 상세" });
      break;
    case "vulnerabilities":
      items.push({ label: "보안 위험 분석" });
      break;
    case "vulnerability":
      items.push({ label: "보안 위험 분석", onClick: () => go({ name: "vulnerabilities" }) }, { label: "보안 문제 상세" });
      break;
    case "guides":
      items.push({ label: "보안 가이드" });
      break;
    case "guide":
      items.push({ label: "보안 가이드", onClick: () => go({ name: "guides" }) }, { label: "기기별 가이드" });
      break;
    case "action":
      items.push({ label: "보안 가이드", onClick: () => go({ name: "guides" }) }, { label: "액션 플랜" });
      break;
    case "settings":
      items.push({ label: "설정" });
      break;
  }
  return (
    <nav className="breadcrumbs" aria-label="현재 위치">
      {items.map((item, i) => (
        <span key={i}>
          {i > 0 && <ChevronRight />}
          {item.onClick ? (
            <button onClick={item.onClick}>{item.label}</button>
          ) : (
            <b className={i === items.length - 1 ? "current" : ""}>{item.label}</b>
          )}
        </span>
      ))}
    </nav>
  );
}

export default function App() {
  const [booted, setBooted] = useState(false);
  const [user, setUser] = useState<UserResponse | null>(null);
  const [home, setHome] = useState<HomeResponse | null>(null);
  const [bootError, setBootError] = useState<string | null>(null);

  const [route, setRoute] = useState<Route>({ name: "dashboard" });
  const [mobileOpen, setMobileOpen] = useState(false);
  const [noticeOpen, setNoticeOpen] = useState(false);
  const [chatOpen, setChatOpen] = useState(false);
  const [chatTarget, setChatTarget] = useState<ChatTarget | null>(null);

  async function bootstrapHome() {
    const homes = await homesApi.list();
    if (homes.length > 0) {
      setHome(homes[0]);
      return;
    }
    const created = await homesApi.create("우리 집");
    setHome(created);
  }

  async function bootstrap() {
    setBootError(null);
    const token = getToken();
    if (!token) {
      setBooted(true);
      return;
    }
    try {
      const me = await usersApi.me();
      setUser(me);
      await bootstrapHome();
    } catch (e) {
      if (e instanceof ApiError && e.status === 401) {
        setToken(null);
      } else {
        setBootError(e instanceof ApiError ? e.message : "초기 데이터를 불러오지 못했습니다.");
      }
    } finally {
      setBooted(true);
    }
  }

  useEffect(() => {
    bootstrap();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  async function onLogin(token: string) {
    setToken(token);
    setBooted(false);
    setBootError(null);
    try {
      const me = await usersApi.me();
      setUser(me);
      await bootstrapHome();
    } catch (e) {
      setBootError(e instanceof ApiError ? e.message : "로그인 후 초기화에 실패했습니다.");
    } finally {
      setBooted(true);
    }
  }

  function onLogout() {
    authApi.logout().catch(() => {});
    setToken(null);
    setUser(null);
    setHome(null);
    setRoute({ name: "dashboard" });
    setChatOpen(false);
  }

  function go(next: Route) {
    setRoute(next);
    setMobileOpen(false);
    setNoticeOpen(false);
    if (typeof window !== "undefined") window.scrollTo(0, 0);
  }

  function openChat(target?: ChatTarget) {
    setChatTarget(target ?? null);
    setChatOpen(true);
  }

  if (!booted) return <LoadingBlock label="SafeHome을 불러오는 중이에요" />;
  if (!getToken() || !user) return <Auth onLogin={onLogin} />;
  if (bootError && !home) {
    return <ErrorBlock message={bootError} onRetry={bootstrap} />;
  }
  if (!home) return <LoadingBlock label="Home 정보를 준비하는 중이에요" />;

  const ctx: PageCtx = {
    homeId: home.id,
    home,
    go,
    openChat,
    refreshHome: async () => {
      const homes = await homesApi.list();
      const refreshed = homes.find((h) => h.id === home.id) ?? homes[0] ?? null;
      if (refreshed) setHome(refreshed);
    },
  };

  return (
    <main className="shell">
      <button className="mobile-menu" onClick={() => setMobileOpen(!mobileOpen)} aria-label="메뉴">
        <Menu size={20} />
      </button>
      <aside className={mobileOpen ? "side open" : "side"}>
        <button className="logo" onClick={() => go({ name: "dashboard" })}>
          <span className="logo-icon">
            <ShieldCheck size={21} />
          </span>
          <span>
            <b>SafeHome</b>
            <small>IoT SECURITY</small>
          </span>
        </button>
        <nav>
          {NAV_ITEMS.map(({ route: r, label, icon: Icon }) => (
            <button key={r.name} onClick={() => go(r)} className={parentSection(route) === r.name ? "side-link active" : "side-link"}>
              <Icon size={19} />
              <span>{label}</span>
            </button>
          ))}
        </nav>
        <div className="side-bottom">
          <button onClick={() => go({ name: "settings" })} className={route.name === "settings" ? "side-link active" : "side-link"}>
            <SettingsIcon size={19} />
            <span>설정</span>
          </button>
          <div className="mini-profile">
            <span className="user-avatar">{user.email.slice(0, 1).toUpperCase()}</span>
            <span>
              <b>{user.email.split("@")[0]}</b>
              <small>{user.email}</small>
            </span>
            <button onClick={onLogout} aria-label="로그아웃">
              <LogOut size={16} />
            </button>
          </div>
        </div>
      </aside>

      <section className="main">
        <header className="header">
          {breadcrumbFor(route, go)}
          <div className="header-actions">
            <button className="header-btn" onClick={() => setNoticeOpen(!noticeOpen)} aria-label="알림">
              <Bell size={19} />
              <i />
            </button>
            <span className="user-avatar sm">{user.email.slice(0, 1).toUpperCase()}</span>
            <ChevronDown size={14} />
          </div>
          {noticeOpen && <Notifications close={() => setNoticeOpen(false)} go={go} />}
        </header>
        <div className="page">
          {route.name === "dashboard" && <Dashboard ctx={ctx} />}
          {route.name === "scan" && <ScanPage ctx={ctx} />}
          {route.name === "devices" && <Devices ctx={ctx} />}
          {route.name === "device" && <DeviceDetail ctx={ctx} deviceId={route.deviceId} />}
          {route.name === "vulnerabilities" && <Vulnerabilities ctx={ctx} />}
          {route.name === "vulnerability" && <VulnerabilityDetail ctx={ctx} issueId={route.issueId} />}
          {route.name === "guides" && <Guides ctx={ctx} />}
          {route.name === "guide" && <DeviceGuide ctx={ctx} deviceId={route.deviceId} />}
          {route.name === "action" && <ActionPlan ctx={ctx} issueId={route.issueId} />}
          {route.name === "settings" && <SettingsPage ctx={ctx} user={user} onLogout={onLogout} />}
        </div>
      </section>

      <button className="chat-fab" onClick={() => (chatOpen ? setChatOpen(false) : openChat())}>
        <MessageCircle size={20} />
        <span>보안 도우미</span>
      </button>
      {chatOpen && <Chat key={JSON.stringify(chatTarget)} close={() => setChatOpen(false)} target={chatTarget} />}
    </main>
  );
}
