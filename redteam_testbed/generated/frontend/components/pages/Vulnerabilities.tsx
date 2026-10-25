"use client";

import { useEffect, useMemo, useState } from "react";
import { ChevronRight, RefreshCw, ShieldCheck } from "lucide-react";
import { ApiError, securityIssuesApi } from "../../lib/api";
import type { RiskLevel, SecurityIssueResponse } from "../../lib/types";
import { riskItemLabel } from "../../lib/risk-items";
import { Card, ErrorBlock, LoadingBlock } from "../ui/Shared";
import type { PageCtx } from "../../lib/app-ctx";

const SEVERITIES: { level: RiskLevel; label: string; cls: string }[] = [
  { level: "critical", label: "매우 높음", cls: "critical" },
  { level: "high", label: "높음", cls: "high" },
  { level: "medium", label: "보통", cls: "medium" },
  { level: "low", label: "낮음", cls: "low" },
];

export default function Vulnerabilities({ ctx }: { ctx: PageCtx }) {
  const [issues, setIssues] = useState<SecurityIssueResponse[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [showResolved, setShowResolved] = useState(false);

  async function load() {
    setError(null);
    try {
      const res = await securityIssuesApi.listForHome(ctx.homeId);
      setIssues(res.issues);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "보안 위험 목록을 불러오지 못했습니다.");
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ctx.homeId]);

  const visible = useMemo(() => {
    const list = issues ?? [];
    return showResolved ? list : list.filter((i) => i.status === "open");
  }, [issues, showResolved]);

  const severityCounts = useMemo(() => {
    const counts: Record<RiskLevel, number> = { critical: 0, high: 0, medium: 0, low: 0 };
    visible.forEach((i) => counts[i.severity]++);
    return counts;
  }, [visible]);

  if (error) return <ErrorBlock message={error} onRetry={load} />;
  if (!issues) return <LoadingBlock label="보안 위험 분석 결과를 불러오는 중이에요" />;

  return (
    <>
      <div className="page-head">
        <div>
          <p className="overline">SECURITY RISK ANALYSIS</p>
          <h1>보안 위험 분석</h1>
          <p>알려진 취약점뿐 아니라 잘못된 설정, 네트워크 노출과 인증 문제도 함께 분석합니다.</p>
        </div>
        <button className="secondary" onClick={load}>
          <RefreshCw /> 최신 정보 반영
        </button>
      </div>

      <div className="severity-grid">
        {SEVERITIES.map((s) => (
          <div className={"severity " + s.cls} key={s.level}>
            <span>{s.label}</span>
            <b>{severityCounts[s.level]}</b>
            <small>발견됨</small>
          </div>
        ))}
      </div>

      <div className="risk-scope">
        <ShieldCheck />
        <span>
          <b>분석 범위</b>
          <small>알려진 취약점 · 잘못된 설정 · 네트워크 노출 · 약한 인증 · 암호화 문제</small>
        </span>
        <label style={{ marginLeft: "auto", display: "flex", alignItems: "center", gap: 6, fontSize: 10 }}>
          <input type="checkbox" checked={showResolved} onChange={(e) => setShowResolved(e.target.checked)} />
          해결된 문제도 보기
        </label>
      </div>

      <Card title="발견된 보안 문제" kicker={`${visible.length} SECURITY ISSUES`}>
        {visible.length === 0 ? (
          <p style={{ fontSize: 11, color: "var(--muted)" }}>발견된 보안 문제가 없어요.</p>
        ) : (
          <div className="vuln-table risk-table">
            <div className="table-head">
              <span>보안 문제</span>
              <span>영향받는 기기</span>
              <span>유형</span>
              <span>위험도</span>
              <span />
            </div>
            {visible.map((v) => (
              <button key={v.id} onClick={() => ctx.go({ name: "vulnerability", issueId: v.id })}>
                <span>
                  <b>
                    {v.title} {v.status === "resolved" && <span className="done-label">해결됨</span>}
                  </b>
                  <small>{v.description}</small>
                </span>
                <span>{v.device ? v.device.display_name ?? v.device.hostname ?? v.device.ip : `기기 #${v.device_id}`}</span>
                <span>
                  <i className="category-pill">{riskItemLabel(v.item_number)}</i>
                </span>
                <span>
                  <i className={"severity-pill " + (v.severity === "critical" ? "critical" : v.severity === "high" ? "high" : "medium")}>
                    {SEVERITIES.find((s) => s.level === v.severity)?.label}
                  </i>
                </span>
                <ChevronRight />
              </button>
            ))}
          </div>
        )}
      </Card>
    </>
  );
}
