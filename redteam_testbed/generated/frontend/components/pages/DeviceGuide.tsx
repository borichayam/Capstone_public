"use client";

import { useEffect, useState } from "react";
import { AlertTriangle, ArrowLeft, CheckCircle2, ChevronRight, Clock3, RefreshCw, ShieldCheck, SlidersHorizontal } from "lucide-react";
import { ApiError, devicesApi, securityIssuesApi } from "../../lib/api";
import type { ActionPlanResponse, DeviceResponse, SecurityIssueResponse } from "../../lib/types";
import { deviceTypeIcon, deviceDisplayName } from "../../lib/device-meta";
import { ErrorBlock, LoadingBlock, Risk } from "../ui/Shared";
import { SafeHomeMascot } from "../ui/SafeHomeMascot";
import type { PageCtx } from "../../lib/app-ctx";
import type { CSSVarStyle } from "../../lib/css-vars";

interface IssueWithPlan {
  issue: SecurityIssueResponse;
  plan: ActionPlanResponse | null;
  planError: boolean;
}

export default function DeviceGuide({ ctx, deviceId }: { ctx: PageCtx; deviceId: number }) {
  const [device, setDevice] = useState<DeviceResponse | null>(null);
  const [rows, setRows] = useState<IssueWithPlan[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function load() {
    setError(null);
    setRows(null);
    try {
      const [d, homeIssues] = await Promise.all([
        devicesApi.get(deviceId),
        securityIssuesApi.listForHome(ctx.homeId, { status: "open" }),
      ]);
      setDevice(d);
      const deviceIssues = homeIssues.issues.filter((i) => i.device_id === deviceId);
      const withPlans = await Promise.all(
        deviceIssues.map(async (issue): Promise<IssueWithPlan> => {
          try {
            const plan = await securityIssuesApi.getGuide(issue.id);
            return { issue, plan, planError: false };
          } catch {
            return { issue, plan: null, planError: true };
          }
        })
      );
      setRows(withPlans);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "기기별 가이드를 불러오지 못했습니다.");
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [deviceId, ctx.homeId]);

  if (error) return <ErrorBlock message={error} onRetry={load} />;
  if (!device || !rows) return <LoadingBlock label="기기별 가이드를 불러오는 중이에요" />;

  const Icon = deviceTypeIcon(device.device_type);
  const totalSteps = rows.reduce((s, r) => s + (r.plan?.steps.length ?? 0), 0);
  const doneSteps = rows.reduce((s, r) => s + (r.plan?.steps.filter((st) => st.my_progress?.completed).length ?? 0), 0);
  const totalMinutes = rows.reduce((s, r) => s + (r.plan?.steps.reduce((a, st) => a + (st.estimated_minutes ?? 0), 0) ?? 0), 0);
  const anyPlanError = rows.some((r) => r.planError);
  const allDone = totalSteps > 0 && doneSteps === totalSteps;

  return (
    <>
      <button className="back-link" onClick={() => ctx.go({ name: "guides" })}>
        <ArrowLeft /> 기기별 가이드 목록
      </button>
      <div className="device-guide-head">
        <div className="device-guide-identity">
          <span className={"device-ico lg " + (device.latest_risk?.risk_level === "low" ? "green" : "red")}>
            <Icon />
          </span>
          <div>
            <span className="status-row">
              {device.latest_risk ? (
                <Risk level={device.latest_risk.risk_level} score={device.latest_risk.display_score} />
              ) : (
                <span className="risk green">검사 필요</span>
              )}
            </span>
            <h1>{deviceDisplayName(device)}</h1>
            <p>
              {rows.length}개의 보안 조치가 필요합니다{totalMinutes > 0 ? ` · 예상 총 소요시간 약 ${totalMinutes}분` : ""}
            </p>
          </div>
        </div>
        <div className="guide-completion">
          <div
            className="score-dial small-dial"
            style={{ "--dial": totalSteps > 0 ? `${(doneSteps / totalSteps) * 100}%` : "0%" } as CSSVarStyle}
          >
            <b>
              {doneSteps}/{totalSteps}
            </b>
            <small>완료</small>
          </div>
          <span>
            <b>{totalSteps > 0 ? `${Math.round((doneSteps / totalSteps) * 100)}% 진행` : "대기 중"}</b>
            <small>{anyPlanError ? "가이드 서비스 준비 중" : "필수 조치부터 시작해보세요."}</small>
          </span>
        </div>
      </div>

      {rows.length === 0 ? (
        <p style={{ fontSize: 11, color: "var(--muted)" }}>이 기기에는 열려 있는 보안 문제가 없어요.</p>
      ) : (
        <div className="issue-plan-list">
          {rows.map(({ issue, plan, planError }) => {
            const steps = plan?.steps ?? [];
            const done = steps.length > 0 && steps.every((s) => s.my_progress?.completed);
            const hasRequired = steps.some((s) => s.priority === "required");
            const minutes = steps.reduce((a, s) => a + (s.estimated_minutes ?? 0), 0);
            const difficulty = steps[0]?.difficulty ?? null;
            return (
              <section className={done ? "issue-plan done" : "issue-plan"} key={issue.id}>
                <div className="issue-plan-top">
                  <span className={"priority " + (hasRequired || issue.severity === "high" || issue.severity === "critical" ? "required" : "recommended")}>
                    {hasRequired || issue.severity === "high" || issue.severity === "critical" ? "필수" : "권장"}
                  </span>
                  {done && (
                    <span className="done-label">
                      <CheckCircle2 /> 완료
                    </span>
                  )}
                  <button onClick={() => ctx.go({ name: "vulnerability", issueId: issue.id })}>
                    보안 문제 상세 <ChevronRight />
                  </button>
                </div>
                <h2>{issue.title}</h2>
                <div className="why-box">
                  <b>
                    <AlertTriangle /> 왜 위험한가요?
                  </b>
                  <p>{issue.description}</p>
                  {issue.possible_impacts.length > 0 && <small>발생 가능한 피해 · {issue.possible_impacts.join(" · ")}</small>}
                </div>
                <div className="plan-meta">
                  <span>
                    <Clock3 /> {minutes > 0 ? `약 ${minutes}분` : planError ? "가이드 준비 중" : "확인 필요"}
                  </span>
                  {difficulty && (
                    <span>
                      <SlidersHorizontal /> 난이도 {difficulty}
                    </span>
                  )}
                  <span>
                    <ShieldCheck /> 완료 시 위험도 감소
                  </span>
                </div>
                <button className={done ? "secondary" : "primary"} onClick={() => ctx.go({ name: "action", issueId: issue.id })}>
                  {done ? "액션 플랜 다시 보기" : "액션 플랜 시작"} <ChevronRight />
                </button>
              </section>
            );
          })}
        </div>
      )}

      <div className="bottom-cta">
        <div>
          {rows.length > 0 ? (
            <SafeHomeMascot variant={allDone ? "success" : "warning"} size="small" animate={false} />
          ) : (
            <ShieldCheck />
          )}
          <span>
            <b>모든 조치를 완료했다면</b>
            <small>다시 검사해 실제로 문제가 해결됐는지 확인해보세요.</small>
          </span>
        </div>
        <button className="secondary" onClick={() => ctx.go({ name: "scan" })}>
          <RefreshCw /> 이 기기 다시 검사
        </button>
      </div>
    </>
  );
}
