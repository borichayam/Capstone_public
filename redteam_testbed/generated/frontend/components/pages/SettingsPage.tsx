"use client";

import { useEffect, useState } from "react";
import { KeyRound, LogOut, Server } from "lucide-react";
import { ApiError, authApi, homesApi, usersApi } from "../../lib/api";
import type { AgentStatusResponse, NotificationSettingsResponse, UserResponse } from "../../lib/types";
import { formatDateTime } from "../../lib/device-meta";
import { Card, ErrorBlock, Info, LoadingBlock } from "../ui/Shared";
import type { PageCtx } from "../../lib/app-ctx";

const TOGGLES: { key: keyof NotificationSettingsResponse; label: string; desc: string }[] = [
  { key: "notify_high_risk_found", label: "고위험 취약점 알림", desc: "중요한 변경이 생기면 알려드려요" },
  { key: "notify_new_device", label: "새 기기 발견", desc: "중요한 변경이 생기면 알려드려요" },
  { key: "notify_scan_completed", label: "스캔 완료", desc: "검사가 끝나면 알려드려요" },
  { key: "notify_rpi_agent_status", label: "Agent 연결 상태", desc: "중요한 변경이 생기면 알려드려요" },
];

export default function SettingsPage({ ctx, user, onLogout }: { ctx: PageCtx; user: UserResponse; onLogout: () => void }) {
  const [settings, setSettings] = useState<NotificationSettingsResponse | null>(null);
  const [agentStatus, setAgentStatus] = useState<AgentStatusResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [consentPending, setConsentPending] = useState(false);
  const [deletePending, setDeletePending] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [ipInput, setIpInput] = useState(ctx.home.rpi_ip_address ?? "");
  const [ipPending, setIpPending] = useState(false);

  async function load() {
    setError(null);
    try {
      const [s, a] = await Promise.all([
        usersApi.getNotificationSettings(),
        homesApi.getAgentStatus(ctx.homeId),
      ]);
      setSettings(s);
      setAgentStatus(a);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "설정을 불러오지 못했습니다.");
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ctx.homeId]);

  useEffect(() => {
    setIpInput(ctx.home.rpi_ip_address ?? "");
  }, [ctx.home.rpi_ip_address]);

  async function toggleSetting(key: keyof NotificationSettingsResponse) {
    if (!settings) return;
    const next = { ...settings, [key]: !settings[key] };
    setSettings(next);
    try {
      await usersApi.updateNotificationSettings({ [key]: next[key] });
    } catch (e) {
      setSettings(settings);
      setError(e instanceof ApiError ? e.message : "알림 설정을 저장하지 못했습니다.");
    }
  }

  async function toggleConsent() {
    setConsentPending(true);
    try {
      await homesApi.update(ctx.homeId, { active_probing_consent: !ctx.home.active_probing_consent });
      await ctx.refreshHome();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "능동 점검 동의 설정을 저장하지 못했습니다.");
    } finally {
      setConsentPending(false);
    }
  }

  async function saveRpiIp() {
    setIpPending(true);
    setError(null);
    setNotice(null);
    try {
      const trimmed = ipInput.trim();
      const updated = await homesApi.update(ctx.homeId, { rpi_ip_address: trimmed === "" ? null : trimmed });
      setIpInput(updated.rpi_ip_address ?? "");
      await ctx.refreshHome();
      await load();
      setNotice("RPi IP 주소를 저장했습니다.");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "RPi IP 주소를 저장하지 못했습니다.");
    } finally {
      setIpPending(false);
    }
  }

  async function requestPasswordChange() {
    setNotice(null);
    try {
      await authApi.requestPasswordReset(user.email);
      setNotice("비밀번호 재설정 링크를 이메일로 보냈어요.");
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "요청을 처리하지 못했습니다.");
    }
  }

  async function deleteAccount() {
    setDeletePending(true);
    try {
      await usersApi.deleteMe();
      onLogout();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "회원 탈퇴를 처리하지 못했습니다.");
      setDeletePending(false);
    }
  }

  if (error && !settings) return <ErrorBlock message={error} onRetry={load} />;

  return (
    <>
      <div className="page-head">
        <div>
          <p className="overline">PREFERENCES</p>
          <h1>설정</h1>
          <p>내 정보와 알림, 에이전트 연결을 관리합니다.</p>
        </div>
      </div>

      {error && <div className="inline-error">{error}</div>}
      {notice && (
        <div className="inline-error" style={{ color: "#2f9676", background: "#e9f7f1", borderColor: "#cdeade" }}>
          {notice}
        </div>
      )}

      <div className="settings-grid">
        <Card title="내 정보" kicker="PROFILE">
          <div className="profile-form">
            <div className="profile-photo">{user.email.slice(0, 1).toUpperCase()}</div>
            <label>
              이메일
              <input value={user.email} readOnly />
            </label>
            <label>
              시간대
              <input value={user.timezone} readOnly />
            </label>
            <button className="secondary" onClick={requestPasswordChange}>
              <KeyRound /> 비밀번호 변경
            </button>
          </div>
        </Card>

        <Card title="알림 설정" kicker="NOTIFICATIONS">
          {!settings ? (
            <LoadingBlock label="불러오는 중" />
          ) : (
            <div className="toggle-list">
              {TOGGLES.map((t) => (
                <label key={t.key}>
                  <span>
                    <b>{t.label}</b>
                    <small>{t.desc}</small>
                  </span>
                  <input type="checkbox" checked={settings[t.key]} onChange={() => toggleSetting(t.key)} />
                </label>
              ))}
            </div>
          )}
        </Card>

        <Card title="Home Protector Agent" kicker="RASPBERRY PI">
          {!agentStatus ? (
            <LoadingBlock label="불러오는 중" />
          ) : (
            <div className="agent">
              <span className="agent-icon">
                <Server />
              </span>
              <div>
                <span className={agentStatus.online ? "connected" : "danger-text"}>
                  <i /> {agentStatus.online ? "연결됨" : "오프라인"}
                </span>
                <h3>Raspberry Pi</h3>
                <Info
                  rows={[
                    ["IP 주소", agentStatus.ip_address ?? "연결된 적 없음"],
                    ["마지막 통신", formatDateTime(agentStatus.last_heartbeat_at)],
                    ["Agent 버전", agentStatus.agent_version ?? "-"],
                  ]}
                />
                <div className="agent-ip-form">
                  <label>
                    RPi IP 주소
                    <input
                      value={ipInput}
                      onChange={(e) => setIpInput(e.target.value)}
                      placeholder="예: 192.168.0.10"
                      disabled={ipPending}
                    />
                  </label>
                  <button className="secondary" onClick={saveRpiIp} disabled={ipPending}>
                    {ipPending ? "저장 중..." : "저장"}
                  </button>
                </div>
              </div>
            </div>
          )}
        </Card>

        <Card title="능동 점검 동의" kicker="ACTIVE PROBING">
          <div className="consent-row">
            <span>
              <b>제한된 인증 점검 허용</b>
              <small>동의하면 RPi가 계정 잠금을 유발하지 않는 안전한 범위 내에서만 인증 취약점을 점검해요.</small>
            </span>
            <input type="checkbox" checked={ctx.home.active_probing_consent} onChange={toggleConsent} disabled={consentPending} />
          </div>
        </Card>

        <Card title="계정 관리" kicker="ACCOUNT">
          <div className="account-actions">
            <button onClick={onLogout}>
              <LogOut /> 로그아웃
            </button>
            {!confirmDelete ? (
              <button className="danger-text" onClick={() => setConfirmDelete(true)}>
                회원 탈퇴
              </button>
            ) : (
              <>
                <button className="danger-text" onClick={deleteAccount} disabled={deletePending}>
                  {deletePending ? "처리 중..." : "정말 탈퇴할까요?"}
                </button>
                <button onClick={() => setConfirmDelete(false)}>취소</button>
              </>
            )}
          </div>
        </Card>
      </div>
    </>
  );
}
