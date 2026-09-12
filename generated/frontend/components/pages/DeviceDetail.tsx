"use client";

import { useEffect, useState } from "react";
import { AlertTriangle, Router, Settings, ShieldAlert, ShieldCheck } from "lucide-react";
import { ApiError, devicesApi, securityIssuesApi } from "../../lib/api";
import type { DeviceResponse, DeviceRiskItemsResponse, SecurityIssueResponse } from "../../lib/types";
import { deviceTypeIcon, deviceTypeLabel, deviceDisplayName, formatDateTime } from "../../lib/device-meta";
import { Card, ConfidenceBadge, ErrorBlock, Info, LoadingBlock, Risk } from "../ui/Shared";
import { SafeHomeMascot } from "../ui/SafeHomeMascot";
import type { PageCtx } from "../../lib/app-ctx";
import { riskItemLabel } from "../../lib/risk-items";
import { mascotForRiskLevel } from "../../lib/mascot-risk";
import type { CSSVarStyle } from "../../lib/css-vars";

type Tab = "info" | "security" | "network";

export default function DeviceDetail({ ctx, deviceId }: { ctx: PageCtx; deviceId: number }) {
  const [tab, setTab] = useState<Tab>("info");
  const [device, setDevice] = useState<DeviceResponse | null>(null);
  const [riskItems, setRiskItems] = useState<DeviceRiskItemsResponse | null>(null);
  const [issues, setIssues] = useState<SecurityIssueResponse[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setError(null);
    try {
      const [d, home_issues] = await Promise.all([
        devicesApi.get(deviceId),
        securityIssuesApi.listForHome(ctx.homeId),
      ]);
      setDevice(d);
      setIssues(home_issues.issues.filter((i) => i.device_id === deviceId));
      try {
        setRiskItems(await devicesApi.riskItems(deviceId));
      } catch {
        // risk-items가 503(analysis 미구현)이어도 기기 정보 자체는 보여준다.
        setRiskItems(null);
      }
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "기기 정보를 불러오지 못했습니다.");
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deviceId, ctx.homeId]);

  if (error) return <ErrorBlock message={error} onRetry={load} />;
  if (!device) return <LoadingBlock label="기기 정보를 불러오는 중이에요" />;

  const Icon = deviceTypeIcon(device.device_type);
  const openIssues = (issues ?? []).filter((i) => i.status === "open");
  const dangerPorts = new Map<string, SecurityIssueResponse>();
  openIssues.forEach((i) => {
    if (i.affected_port) dangerPorts.set(`${i.affected_port}/${i.affected_service ?? ""}`, i);
  });

  return (
    <>
      <div className="detail-head">
        <span className={"device-ico lg " + (device.latest_risk ? (device.latest_risk.risk_level === "low" ? "green" : device.latest_risk.risk_level === "medium" ? "amber" : "red") : "blue")}>
          <Icon />
        </span>
        <div>
          <span className="status-row">
            {device.latest_risk ? (
              <Risk level={device.latest_risk.risk_level} score={device.latest_risk.display_score} />
            ) : (
              <span className="risk green">검사 필요</span>
            )}
            <em className="online">
              <i /> 등록됨
            </em>
          </span>
          <h1>{deviceDisplayName(device)}</h1>
          <p>
            {device.vendor ?? "제조사 미확인"} · {device.ip}
          </p>
        </div>
        <button className="secondary" onClick={() => ctx.go({ name: "guide", deviceId })}>
          <Settings /> 기기 설정
        </button>
      </div>

      <div className="tabs">
        {(
          [
            ["info", "기기 정보"],
            ["security", "보안 상태"],
            ["network", "네트워크"],
          ] as [Tab, string][]
        ).map(([key, label]) => (
          <button key={key} className={tab === key ? "on" : ""} onClick={() => setTab(key)}>
            {label}
          </button>
        ))}
      </div>

      {tab === "info" && (
        <div className="detail-grid">
          <Card title="기기 정보">
            <Info
              rows={[
                ["기기명", deviceDisplayName(device)],
                ["기기 유형", deviceTypeLabel(device.device_type)],
                ["제조사", device.vendor ?? "미확인"],
                ["모델", device.model ?? "미확인"],
                ["펌웨어 버전", device.firmware_version ?? "미확인"],
                ["마지막 확인", formatDateTime(device.last_seen_at)],
              ]}
            />
          </Card>
          <Card title="연결 정보">
            <Info
              rows={[
                ["IP 주소", device.ip],
                ["MAC 주소", device.mac ?? "미확인"],
                ["등록일", formatDateTime(device.first_seen_at)],
                ["마지막 통신", formatDateTime(device.last_seen_at)],
              ]}
            />
          </Card>
        </div>
      )}

      {tab === "security" && (
        <>
          <section className="device-security-overview">
            <div>
              {device.latest_risk && (
                <SafeHomeMascot
                  variant={mascotForRiskLevel(device.latest_risk.risk_level).variant}
                  intensity={mascotForRiskLevel(device.latest_risk.risk_level).intensity}
                  size="medium"
                  animate={false}
                />
              )}
              <span
                className="security-gauge"
                style={
                  device.latest_risk
                    ? ({ "--dial": `${device.latest_risk.display_score}%` } as CSSVarStyle)
                    : undefined
                }
              >
                <b>{device.latest_risk ? Math.round(device.latest_risk.display_score) : "-"}</b>
                <small>위험도</small>
              </span>
              <span>
                <small>현재 보안 상태</small>
                <h2>{!device.latest_risk ? "아직 검사 기록이 없어요" : openIssues.length > 0 ? "확인이 필요해요" : "양호해요"}</h2>
                <p>{device.latest_risk ? `마지막 검사 ${formatDateTime(device.latest_risk.assessed_at)}` : "스캔을 실행해 보안 상태를 확인해보세요."}</p>
              </span>
            </div>
            <div className="security-counts">
              <span>
                <b className="bad">{openIssues.length}</b>
                <small>발견된 문제</small>
              </span>
              <span>
                <b className="warn">{dangerPorts.size}</b>
                <small>위험 포트</small>
              </span>
              <span>
                <b className="good">{riskItems?.risk_items.length ?? 0}</b>
                <small>채점 항목</small>
              </span>
            </div>
          </section>

          {openIssues.length === 0 ? (
            <Card title="보안 항목 요약">
              <div className="security-list">
                <span className="good">
                  <ShieldCheck /> 발견된 보안 문제가 없어요
                </span>
              </div>
            </Card>
          ) : (
            <Card title="발견된 보안 문제">
              <div className="security-list">
                {openIssues.map((i) => (
                  <span key={i.id} className={i.severity === "high" || i.severity === "critical" ? "bad" : "warn"}>
                    <AlertTriangle /> {i.title}
                    <ConfidenceBadge confidence={i.confidence} />
                    <button onClick={() => ctx.go({ name: "vulnerability", issueId: i.id })}>상세 보기</button>
                  </span>
                ))}
              </div>
            </Card>
          )}

          {riskItems && riskItems.risk_items.length > 0 && (
            <Card title="8항목 채점 상세" kicker="RISK ITEMS">
              <div className="security-list">
                {riskItems.risk_items.map((r) => (
                  <span key={r.item_number} className="good">
                    <ShieldAlert /> {riskItemLabel(r.item_number)}
                    <ConfidenceBadge confidence={r.confidence} />
                    <small style={{ marginLeft: "auto", color: "#8792a3" }}>{r.raw_value.toFixed(2)}점</small>
                  </span>
                ))}
              </div>
            </Card>
          )}
        </>
      )}

      {tab === "network" && (
        <Card title="관련 보안 문제에서 발견된 포트/서비스" kicker={`${dangerPorts.size} PORTS`}>
          {dangerPorts.size === 0 ? (
            <p style={{ fontSize: 11, color: "var(--muted)" }}>연결된 보안 문제에서 발견된 포트가 없어요.</p>
          ) : (
            <div className="port-table">
              <div>
                <span>포트</span>
                <span>서비스</span>
                <span>관련 문제</span>
                <span>위험도</span>
                <span>상태</span>
              </div>
              {[...dangerPorts.entries()].map(([key, issue]) => (
                <div key={key}>
                  <b>{issue.affected_port}</b>
                  <span>{issue.affected_service ?? "-"}</span>
                  <span>{issue.title}</span>
                  <span>{issue.display_severity}</span>
                  <i className={"port-risk " + (issue.severity === "high" || issue.severity === "critical" ? "high" : "caution")}>
                    {issue.severity === "high" || issue.severity === "critical" ? "위험" : "주의"}
                  </i>
                </div>
              ))}
            </div>
          )}
          <div className="network-note">
            <Router />
            <span>
              <b>전체 포트/서비스 원시 목록은 아직 API로 제공되지 않아요</b>
              <small>현재는 보안 문제와 연결된 포트만 표시됩니다(백엔드 확장 필요 — 최종 보고서 참고).</small>
            </span>
          </div>
        </Card>
      )}

      <div className="bottom-cta">
        <div>
          <ShieldCheck />
          <span>
            <b>해결 방법이 필요하신가요?</b>
            <small>문제 설명과 단계별 해결 방법은 이 기기의 보안 가이드에서 확인하세요.</small>
          </span>
        </div>
        <button className="primary" onClick={() => ctx.go({ name: "guide", deviceId })}>
          이 기기의 보안 가이드
        </button>
      </div>
    </>
  );
}
