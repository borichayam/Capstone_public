"use client";

import { useEffect, useState } from "react";
import { AlertTriangle, ChevronRight, History, Plus, ScanLine, ShieldAlert, Smartphone } from "lucide-react";
import { ApiError, devicesApi, notificationsApi, scanApi, securityIssuesApi } from "../../lib/api";
import type { DeviceResponse, NotificationResponse, ScanResponse, SecurityIssueResponse } from "../../lib/types";
import { deviceDisplayName, deviceTypeIcon, formatDateTime, formatRelativeTime } from "../../lib/device-meta";
import { Card, ErrorBlock, Feed, LoadingBlock, Risk, Stat } from "../ui/Shared";
import { SafeHomeMascot, type MascotVariant } from "../ui/SafeHomeMascot";
import type { PageCtx } from "../../lib/app-ctx";
import type { CSSVarStyle } from "../../lib/css-vars";

function notificationTone(type: string): string {
  if (type.includes("high_risk")) return "red";
  if (type.includes("scan")) return "green";
  return "blue";
}

export default function Dashboard({ ctx }: { ctx: PageCtx }) {
  const [devices, setDevices] = useState<DeviceResponse[] | null>(null);
  const [issues, setIssues] = useState<SecurityIssueResponse[] | null>(null);
  const [scans, setScans] = useState<ScanResponse[] | null>(null);
  const [notices, setNotices] = useState<NotificationResponse[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  async function load() {
    setLoading(true);
    setError(null);
    try {
      const [d, i, s, n] = await Promise.all([
        devicesApi.list(ctx.homeId),
        securityIssuesApi.listForHome(ctx.homeId, { status: "open" }),
        scanApi.listForHome(ctx.homeId),
        notificationsApi.list(),
      ]);
      setDevices(d);
      setIssues(i.issues);
      setScans([...s.scans].sort((a, b) => (a.created_at < b.created_at ? 1 : -1)));
      setNotices(n.notifications);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "대시보드를 불러오지 못했습니다.");
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ctx.homeId]);

  if (loading) return <LoadingBlock label="대시보드를 불러오는 중이에요" />;
  if (error) return <ErrorBlock message={error} onRetry={load} />;

  const list = devices ?? [];
  const issueList = issues ?? [];
  const scanList = scans ?? [];
  const noticeList = notices ?? [];

  const riskyDevices = list.filter(
    (d) => d.latest_risk && (d.latest_risk.risk_level === "high" || d.latest_risk.risk_level === "critical")
  );
  const withScore = list.filter((d) => d.latest_risk);
  // display_score는 이미 backend_api가 계산해 준 값이다(0~100, 높을수록
  // 위험함 — risk_score를 그대로 스케일만 바꾼 값). 여기서는 이미 계산된
  // 값들을 단순 평균해 요약 지표로만 쓴다 — 새로운 위험도 판정이 아니라
  // 대시보드 표시용 집계일 뿐이다(frontend.md 5번 섹션).
  const avgRiskScore =
    withScore.length > 0
      ? Math.round(withScore.reduce((sum, d) => sum + (d.latest_risk?.display_score ?? 0), 0) / withScore.length)
      : null;
  // analysis의 risk_level 컷오프(25/50/75%, scoring_rules.py)를 그대로 재사용한
  // 표시용 밴드일 뿐, 새로운 위험도 판정이 아니다(위 avgRiskScore 계산과 동일 원칙).
  const dashboardMascot: { variant: MascotVariant; intensity?: "normal" | "critical" } =
    avgRiskScore === null || avgRiskScore < 25
      ? { variant: "success" }
      : avgRiskScore < 50
      ? { variant: "warning" }
      : avgRiskScore < 75
      ? { variant: "danger", intensity: "normal" }
      : { variant: "danger", intensity: "critical" };

  const highCount = issueList.filter((i) => i.severity === "high" || i.severity === "critical").length;
  const mediumCount = issueList.filter((i) => i.severity === "medium").length;
  const latestScan = scanList[0];
  const priorityDevices = [...riskyDevices]
    .sort((a, b) => (b.latest_risk?.risk_score ?? 0) - (a.latest_risk?.risk_score ?? 0))
    .slice(0, 2);

  const today = new Date().toLocaleDateString("ko-KR", {
    year: "numeric",
    month: "long",
    day: "numeric",
    weekday: "long",
  });

  return (
    <>
      <div className="page-head">
        <div>
          <p className="overline">{today}</p>
          <h1>안녕하세요</h1>
          <p>우리 집 보안 상태를 한눈에 확인해보세요.</p>
        </div>
        <div className="head-actions">
          <span>
            마지막 검사 <b>{latestScan ? formatRelativeTime(latestScan.created_at) : "없음"}</b>
          </span>
          <button className="secondary" onClick={() => ctx.go({ name: "devices" })}>
            <Plus /> 기기 등록
          </button>
          <button className="primary" onClick={() => ctx.go({ name: "scan" })}>
            <ScanLine /> 지금 스캔하기
          </button>
        </div>
      </div>

      <section className="overview">
        <div className="security-score">
          {avgRiskScore !== null && (
            <SafeHomeMascot
              variant={dashboardMascot.variant}
              intensity={dashboardMascot.intensity}
              size="medium"
              animate={false}
            />
          )}
          <div
            className="score-dial"
            style={avgRiskScore !== null ? ({ "--dial": `${avgRiskScore}%` } as CSSVarStyle) : undefined}
          >
            <b>{avgRiskScore ?? "-"}</b>
            <small>/ 100</small>
          </div>
          <div>
            <small>우리 집 위험 점수</small>
            {/* 컷오프는 analysis의 risk_level 기준(LOW<25%, MEDIUM<50%, HIGH<75%,
                CRITICAL>=75% — scoring_rules.py)과 동일하게 맞춘다. */}
            <h2>{avgRiskScore === null ? "아직 검사 기록이 없어요" : avgRiskScore >= 75 ? "즉시 확인이 필요해요" : avgRiskScore >= 25 ? "주의가 필요해요" : "안전한 편이에요"}</h2>
            <em>{withScore.length}개 기기 기준 평균</em>
          </div>
        </div>
        <Stat icon={Smartphone} label="등록 기기" value={String(list.length)} note={`${list.length - riskyDevices.length}개 정상`} tone="blue" />
        <Stat icon={AlertTriangle} label="위험 기기" value={String(riskyDevices.length)} note="확인 필요" tone="red" />
        <Stat icon={ShieldAlert} label="발견된 보안 문제" value={String(issueList.length)} note={`높음 ${highCount} · 보통 ${mediumCount}`} tone="amber" />
      </section>

      <div className="two-col">
        <Card title="먼저 확인할 기기" kicker="PRIORITY CHECK" action="전체 보기" onAction={() => ctx.go({ name: "devices" })}>
          {priorityDevices.length === 0 ? (
            <p style={{ fontSize: 11, color: "var(--muted)" }}>위험도가 높은 기기가 없어요.</p>
          ) : (
            <div className="list">
              {priorityDevices.map((d) => {
                const Icon = deviceTypeIcon(d.device_type);
                return (
                  <button className="device-item" key={d.id} onClick={() => ctx.go({ name: "device", deviceId: d.id })}>
                    <span className={"device-ico " + (d.latest_risk?.risk_level === "critical" ? "red" : "amber")}>
                      <Icon />
                    </span>
                    <span>
                      <b>{deviceDisplayName(d)}</b>
                      <small>{d.ip}</small>
                    </span>
                    {d.latest_risk && <Risk level={d.latest_risk.risk_level} score={d.latest_risk.display_score} />}
                    <ChevronRight />
                  </button>
                );
              })}
            </div>
          )}
        </Card>
        <Card title="최근 보안 알림" kicker="SECURITY FEED">
          {noticeList.length === 0 ? (
            <p style={{ fontSize: 11, color: "var(--muted)" }}>아직 알림이 없어요.</p>
          ) : (
            <div className="feed">
              {noticeList.slice(0, 3).map((n) => (
                <Feed key={n.id} tone={notificationTone(n.type)} title={n.message} text="" time={formatRelativeTime(n.created_at)} />
              ))}
            </div>
          )}
        </Card>
      </div>

      <Card title="최근 스캔" kicker="LATEST SCAN" action="스캔 기록 보기" onAction={() => ctx.go({ name: "scan" })}>
        {!latestScan ? (
          <p style={{ fontSize: 11, color: "var(--muted)" }}>아직 스캔 기록이 없어요. 지금 첫 스캔을 실행해보세요.</p>
        ) : (
          <div className="latest-scan">
            <div className="scan-date">
              <span>
                <History />
              </span>
              <div>
                <b>{formatDateTime(latestScan.created_at)}</b>
                <small>{latestScan.status === "completed" ? "검사 완료" : latestScan.status === "failed" ? `실패 · ${latestScan.error ?? ""}` : latestScan.status}</small>
              </div>
            </div>
            <div className="scan-numbers">
              <span>
                <b>{list.length}</b>기기
              </span>
              <span>
                <b>{issueList.length}</b>취약점
              </span>
              <span className="bad">
                <b>{highCount}</b>고위험
              </span>
            </div>
            <button className="text-btn" onClick={() => ctx.go({ name: "vulnerabilities" })}>
              결과 보기 <ChevronRight />
            </button>
          </div>
        )}
      </Card>
    </>
  );
}
