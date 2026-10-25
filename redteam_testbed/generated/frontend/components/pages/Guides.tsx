"use client";

import { useEffect, useState } from "react";
import { ChevronRight, ClipboardCheck } from "lucide-react";
import { ApiError, devicesApi, securityIssuesApi } from "../../lib/api";
import type { DeviceResponse, SecurityIssueResponse } from "../../lib/types";
import { deviceDisplayName, deviceTypeIcon } from "../../lib/device-meta";
import { EmptyBlock, ErrorBlock, LoadingBlock, Risk } from "../ui/Shared";
import type { PageCtx } from "../../lib/app-ctx";
import { fetchGuideRollup, type GuideRollup } from "../../lib/guide-rollup";

export default function Guides({ ctx }: { ctx: PageCtx }) {
  const [devices, setDevices] = useState<DeviceResponse[] | null>(null);
  const [issues, setIssues] = useState<SecurityIssueResponse[] | null>(null);
  const [rollups, setRollups] = useState<Map<number, GuideRollup> | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [guideServiceDown, setGuideServiceDown] = useState(false);

  async function load() {
    setError(null);
    setRollups(null);
    try {
      const [d, i] = await Promise.all([
        devicesApi.list(ctx.homeId),
        securityIssuesApi.listForHome(ctx.homeId, { status: "open" }),
      ]);
      setDevices(d);
      setIssues(i.issues);

      const byDevice = new Map<number, SecurityIssueResponse[]>();
      i.issues.forEach((issue) => {
        const list = byDevice.get(issue.device_id) ?? [];
        list.push(issue);
        byDevice.set(issue.device_id, list);
      });

      const result = new Map<number, GuideRollup>();
      let anySucceeded = false;
      let anyAttempted = false;
      for (const [deviceId, deviceIssues] of byDevice) {
        anyAttempted = true;
        const rollup = await fetchGuideRollup(deviceIssues);
        if (rollup.serviceAvailable) anySucceeded = true;
        result.set(deviceId, rollup);
      }
      setRollups(result);
      setGuideServiceDown(anyAttempted && !anySucceeded);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "보안 가이드 목록을 불러오지 못했습니다.");
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ctx.homeId]);

  if (error) return <ErrorBlock message={error} onRetry={load} />;
  if (!devices || !issues || !rollups) return <LoadingBlock label="보안 가이드를 불러오는 중이에요" />;

  const byDevice = new Map<number, SecurityIssueResponse[]>();
  issues.forEach((issue) => {
    const list = byDevice.get(issue.device_id) ?? [];
    list.push(issue);
    byDevice.set(issue.device_id, list);
  });
  const guided = devices.filter((d) => byDevice.has(d.id));

  const totalIssues = issues.length;
  const totalDone = [...rollups.values()].reduce((s, r) => s + r.doneSteps, 0);
  const totalSteps = [...rollups.values()].reduce((s, r) => s + r.totalSteps, 0);

  return (
    <>
      <div className="page-head">
        <div>
          <p className="overline">DEVICE SECURITY GUIDES</p>
          <h1>보안 가이드</h1>
          <p>기기별로 발견된 문제와 필요한 조치를 한곳에서 확인하세요.</p>
        </div>
      </div>

      {guided.length === 0 ? (
        <EmptyBlock title="조치가 필요한 기기가 없어요" desc="열려 있는 보안 문제가 없어요. 스캔을 실행해 최신 상태를 확인해보세요." action="스캔하러 가기" onAction={() => ctx.go({ name: "scan" })} />
      ) : (
        <>
          <div className="guide-summary">
            <span>
              <ClipboardCheck />
            </span>
            <div>
              <small>조치가 필요한 기기</small>
              <b>{guided.length}대</b>
            </div>
            <div className="guide-progress">
              <span>
                <i style={{ width: totalSteps > 0 ? `${Math.round((totalDone / totalSteps) * 100)}%` : "0%" }} />
              </span>
              <small>
                {guideServiceDown
                  ? "가이드 서비스가 아직 준비되지 않았어요 — 문제 개수만 표시돼요."
                  : `전체 보안 문제 ${totalIssues}개 중 ${totalDone}/${totalSteps} 단계 완료`}
              </small>
            </div>
          </div>

          <div className="device-guide-grid">
            {guided.map((d) => {
              const Icon = deviceTypeIcon(d.device_type);
              const deviceIssues = byDevice.get(d.id) ?? [];
              const rollup = rollups.get(d.id);
              const risky = d.latest_risk && (d.latest_risk.risk_level === "high" || d.latest_risk.risk_level === "critical");
              return (
                <button className="device-guide-card" key={d.id} onClick={() => ctx.go({ name: "guide", deviceId: d.id })}>
                  <div className="device-card-top">
                    <span className={"device-ico " + (risky ? "red" : "amber")}>
                      <Icon />
                    </span>
                    {d.latest_risk && <Risk level={d.latest_risk.risk_level} score={d.latest_risk.display_score} />}
                  </div>
                  <h2>{deviceDisplayName(d)}</h2>
                  <p>
                    {d.vendor ?? "제조사 미확인"} · 해결할 보안 문제 {deviceIssues.length}개
                  </p>
                  <div className="device-guide-stats">
                    <span>
                      <b>{rollup && rollup.serviceAvailable ? `${rollup.doneSteps} / ${rollup.totalSteps}` : "-"}</b>
                      <small>조치 완료</small>
                    </span>
                    <span>
                      <b>{rollup && rollup.serviceAvailable && rollup.totalMinutes > 0 ? `약 ${rollup.totalMinutes}분` : "-"}</b>
                      <small>예상 소요시간</small>
                    </span>
                  </div>
                  <div className="mini-progress">
                    <i style={{ width: rollup && rollup.serviceAvailable && rollup.totalSteps > 0 ? `${(rollup.doneSteps / rollup.totalSteps) * 100}%` : "0%" }} />
                  </div>
                  <span className="card-link">
                    기기별 가이드 보기 <ChevronRight />
                  </span>
                </button>
              );
            })}
          </div>
        </>
      )}
    </>
  );
}
