"use client";

import { useEffect, useState } from "react";
import { ArrowLeft, CheckCircle2, Circle, Clock3, MessageCircle, RefreshCw, SlidersHorizontal } from "lucide-react";
import { ApiError, actionStepsApi, securityIssuesApi } from "../../lib/api";
import type { ActionStepResponse, SecurityIssueResponse } from "../../lib/types";
import { deviceDisplayName, deviceTypeIcon } from "../../lib/device-meta";
import { ErrorBlock, LoadingBlock } from "../ui/Shared";
import type { PageCtx } from "../../lib/app-ctx";

export default function ActionPlan({ ctx, issueId }: { ctx: PageCtx; issueId: string }) {
  const [issue, setIssue] = useState<SecurityIssueResponse | null>(null);
  const [steps, setSteps] = useState<ActionStepResponse[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pendingStepId, setPendingStepId] = useState<number | null>(null);

  async function load() {
    setError(null);
    try {
      const [i, plan] = await Promise.all([securityIssuesApi.get(issueId), securityIssuesApi.getGuide(issueId)]);
      setIssue(i);
      setSteps(plan.steps.sort((a, b) => a.step_order - b.step_order));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "액션 플랜을 불러오지 못했습니다.");
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [issueId]);

  async function toggle(step: ActionStepResponse) {
    setPendingStepId(step.id);
    const nextCompleted = !step.my_progress?.completed;
    try {
      const progress = await actionStepsApi.updateProgress(step.id, nextCompleted);
      setSteps((prev) => (prev ? prev.map((s) => (s.id === step.id ? { ...s, my_progress: progress } : s)) : prev));
    } catch (e) {
      // StepProgress 저장 실패는 조용히 무시하지 않고 사용자에게 알린다.
      setError(e instanceof ApiError ? e.message : "완료 표시를 저장하지 못했습니다.");
    } finally {
      setPendingStepId(null);
    }
  }

  if (error && !steps) return <ErrorBlock message={error} onRetry={load} />;
  if (!issue || !steps) return <LoadingBlock label="액션 플랜을 불러오는 중이에요" />;

  const totalMinutes = steps.reduce((a, s) => a + (s.estimated_minutes ?? 0), 0);
  const difficulty = steps.find((s) => s.difficulty)?.difficulty ?? "-";
  const DeviceIcon = issue.device ? deviceTypeIcon(issue.device.device_type) : undefined;

  return (
    <>
      <button className="back-link" onClick={() => ctx.go({ name: "guide", deviceId: issue.device_id })}>
        <ArrowLeft /> {issue.device ? deviceDisplayName({ display_name: issue.device.display_name, hostname: issue.device.hostname, ip: issue.device.ip }) : "기기"} 가이드
      </button>
      <div className="guide-head">
        <div>
          <span className="device-tag">
            {DeviceIcon && <DeviceIcon />}{" "}
            {issue.device ? deviceDisplayName({ display_name: issue.device.display_name, hostname: issue.device.hostname, ip: issue.device.ip }) : `기기 #${issue.device_id}`}
          </span>
          <h1>{issue.title}</h1>
          <p>{issue.description}</p>
        </div>
        <div>
          <span>
            <Clock3 /> 예상 소요시간 <b>{totalMinutes > 0 ? `약 ${totalMinutes}분` : "미정"}</b>
          </span>
          <span>
            <SlidersHorizontal /> 난이도 <b>{difficulty}</b>
          </span>
        </div>
      </div>

      {error && <div className="inline-error">{error}</div>}

      {steps.length === 0 ? (
        <p style={{ fontSize: 11, color: "var(--muted)" }}>아직 준비된 조치 단계가 없어요.</p>
      ) : (
        <div className="steps">
          {steps.map((step, i) => {
            const done = !!step.my_progress?.completed;
            return (
              <section className={done ? "step done" : "step"} key={step.id}>
                <span className="step-num">{done ? <CheckCircle2 /> : i + 1}</span>
                <div>
                  <small>STEP {i + 1}</small>
                  <h3>{step.title}</h3>
                  <p>{step.description}</p>
                  <button className={done ? "completed" : "secondary"} onClick={() => toggle(step)} disabled={pendingStepId === step.id}>
                    {done ? (
                      <>
                        <CheckCircle2 /> 완료됨
                      </>
                    ) : (
                      <>
                        <Circle /> {pendingStepId === step.id ? "저장 중..." : "완료 표시"}
                      </>
                    )}
                  </button>
                  <button
                    className="ask"
                    onClick={() =>
                      ctx.openChat({
                        deviceId: issue.device_id,
                        issueId: issue.id,
                        stepId: step.id,
                        label: `${issue.title} · STEP ${i + 1}. ${step.title}`,
                      })
                    }
                  >
                    <MessageCircle /> 이 단계가 이해되지 않나요?
                  </button>
                </div>
              </section>
            );
          })}
        </div>
      )}

      <div className="rescan">
        <span>
          <RefreshCw />
        </span>
        <div>
          <h3>조치를 모두 완료하셨나요?</h3>
          <p>다시 검사해 위험 요소가 실제로 해결되었는지 확인해보세요.</p>
        </div>
        <button className="primary" onClick={() => ctx.go({ name: "scan" })}>
          <RefreshCw /> 다시 검사하기
        </button>
      </div>
    </>
  );
}
