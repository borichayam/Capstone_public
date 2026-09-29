import { securityIssuesApi } from "./api";
import type { SecurityIssueResponse } from "./types";

export interface GuideRollup {
  totalSteps: number;
  doneSteps: number;
  totalMinutes: number;
  serviceAvailable: boolean;
}

/** 기기 하나에 딸린 open SecurityIssue들의 ActionPlan을 모두 가져와 합산한다.
 * guide 모듈이 아직 없으면(503) 그 이슈만 집계에서 제외하고
 * `serviceAvailable=false`로 표시한다 — 실패를 숨기지 않고 그대로 알린다. */
export async function fetchGuideRollup(issues: SecurityIssueResponse[]): Promise<GuideRollup> {
  let totalSteps = 0;
  let doneSteps = 0;
  let totalMinutes = 0;
  let anySucceeded = false;

  await Promise.all(
    issues.map(async (issue) => {
      try {
        const plan = await securityIssuesApi.getGuide(issue.id);
        anySucceeded = true;
        totalSteps += plan.steps.length;
        doneSteps += plan.steps.filter((s) => s.my_progress?.completed).length;
        totalMinutes += plan.steps.reduce((sum, s) => sum + (s.estimated_minutes ?? 0), 0);
      } catch {
        // guide 서비스가 아직 없거나(503) 일시적으로 실패 — 이 이슈만 건너뛴다.
      }
    })
  );

  return { totalSteps, doneSteps, totalMinutes, serviceAvailable: anySucceeded };
}
