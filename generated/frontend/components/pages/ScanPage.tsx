"use client";

import { useEffect, useRef, useState } from "react";
import { AlertTriangle, CheckCircle2, ChevronRight, Circle, History, ScanLine } from "lucide-react";
import { ApiError, scanApi } from "../../lib/api";
import type { ScanResponse } from "../../lib/types";
import { formatDateTime } from "../../lib/device-meta";
import { Card, ErrorBlock, LoadingBlock } from "../ui/Shared";
import { SafeHomeMascot, type MascotVariant } from "../ui/SafeHomeMascot";
import type { PageCtx } from "../../lib/app-ctx";

// CLAUDE.md 8번 섹션: stage 5단계는 정보성 표시일 뿐 완료 판정에 쓰지 않는다
// (status만이 유일한 기준). 여기서는 stage를 진행 표시로만 사용한다.
const STAGES: { key: string; label: string }[] = [
  { key: "network_check", label: "네트워크 확인" },
  { key: "device_discovery", label: "기기 탐색" },
  { key: "service_port_scan", label: "서비스 및 포트 검사" },
  { key: "security_analysis", label: "보안 문제 분석" },
  { key: "risk_calculation", label: "위험도 계산" },
];

function stageIndex(stage: string | null): number {
  if (!stage) return -1;
  return STAGES.findIndex((s) => s.key === stage);
}

export default function ScanPage({ ctx }: { ctx: PageCtx }) {
  const [current, setCurrent] = useState<ScanResponse | null>(null);
  const [history, setHistory] = useState<ScanResponse[] | null>(null);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pollRef = useRef<ReturnType<typeof setInterval> | null>(null);

  async function loadHistory() {
    setHistoryError(null);
    try {
      const res = await scanApi.listForHome(ctx.homeId);
      const sorted = [...res.scans].sort((a, b) => (a.created_at < b.created_at ? 1 : -1));
      setHistory(sorted);
      const active = sorted.find((s) => s.status === "queued" || s.status === "running");
      if (active) {
        setCurrent(active);
        startPolling(active.scan_id);
      }
    } catch (e) {
      setHistoryError(e instanceof ApiError ? e.message : "스캔 이력을 불러오지 못했습니다.");
    }
  }

  function startPolling(scanId: string) {
    stopPolling();
    pollRef.current = setInterval(async () => {
      try {
        const res = await scanApi.get(scanId);
        setCurrent(res);
        if (res.status !== "queued" && res.status !== "running") {
          stopPolling();
          loadHistory();
        }
      } catch {
        stopPolling();
      }
    }, 1500);
  }

  function stopPolling() {
    if (pollRef.current) {
      clearInterval(pollRef.current);
      pollRef.current = null;
    }
  }

  useEffect(() => {
    loadHistory();
    return stopPolling;
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ctx.homeId]);

  async function start() {
    setError(null);
    setStarting(true);
    try {
      const res = await scanApi.start(ctx.homeId);
      setCurrent(res);
      startPolling(res.scan_id);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "스캔을 시작하지 못했습니다.");
    } finally {
      setStarting(false);
    }
  }

  const isRunning = current?.status === "queued" || current?.status === "running";
  const isDone = current?.status === "completed";
  const isFailed = current?.status === "failed" || current?.status === "cancelled";
  const curStageIdx = stageIndex(current?.stage ?? null);
  const mascotVariant: MascotVariant = isDone ? "success" : isFailed ? "warning" : isRunning ? "scanning" : "default";

  return (
    <>
      <div className="page-head">
        <div>
          <p className="overline">NETWORK SCAN</p>
          <h1>네트워크 스캔</h1>
          <p>우리 집 네트워크에 연결된 기기와 보안 상태를 검사합니다.</p>
        </div>
      </div>

      <section className="scan-stage">
        <span className="big-scan">
          <SafeHomeMascot variant={mascotVariant} size="xlarge" celebrate={isDone} />
        </span>
        <h2>
          {isDone
            ? "검사가 완료되었습니다"
            : isFailed
            ? "검사를 완료하지 못했어요"
            : isRunning
            ? "우리 집 네트워크를 검사하고 있어요"
            : "새로운 검사를 시작할까요?"}
        </h2>
        <p>
          {isDone
            ? "결과 화면에서 발견된 보안 문제를 확인해보세요."
            : isFailed
            ? current?.error ?? "알 수 없는 오류로 검사가 중단되었습니다."
            : isRunning
            ? "완료될 때까지 이 창을 닫지 않아도 괜찮아요."
            : "검사에는 보통 1~3분 정도 소요됩니다."}
        </p>

        {(isRunning || isDone) && (
          <div className="scan-steps">
            {STAGES.map((s, i) => {
              const done = isDone || curStageIdx > i;
              const isCurrent = !done && curStageIdx === i;
              return (
                <span className={done ? "done" : isCurrent ? "current" : ""} key={s.key}>
                  {done ? <CheckCircle2 /> : <Circle />}
                  {s.label}
                </span>
              );
            })}
          </div>
        )}

        {isFailed && (
          <div className="inline-error" style={{ display: "flex", alignItems: "center", gap: 8, textAlign: "left" }}>
            <AlertTriangle size={16} />
            <span>{current?.error ?? "스캔이 실패했습니다."}</span>
          </div>
        )}

        {error && <div className="inline-error">{error}</div>}

        {!isRunning && (
          <button className="primary" onClick={start} disabled={starting}>
            <ScanLine /> {starting ? "시작하는 중..." : isFailed ? "다시 검사하기" : "검사 시작"}
          </button>
        )}
        {isDone && (
          <button className="primary" onClick={() => ctx.go({ name: "vulnerabilities" })} style={{ marginTop: 10 }}>
            결과 확인 <ChevronRight />
          </button>
        )}
      </section>

      <Card title="스캔 이력" kicker="SCAN HISTORY">
        {historyError ? (
          <ErrorBlock message={historyError} onRetry={loadHistory} />
        ) : history === null ? (
          <LoadingBlock label="이력을 불러오는 중이에요" />
        ) : history.length === 0 ? (
          <p style={{ fontSize: 11, color: "var(--muted)" }}>아직 스캔 이력이 없어요.</p>
        ) : (
          <div className="history-list">
            {history.map((s) => (
              <div key={s.scan_id}>
                <span>
                  <History />
                  <b>{formatDateTime(s.created_at)}</b>
                </span>
                <span>{s.target_scope}</span>
                <span className={s.status === "failed" ? "bad" : ""}>
                  {{ queued: "대기 중", running: "진행 중", completed: "완료", failed: "실패", cancelled: "취소됨" }[s.status]}
                </span>
                <ChevronRight />
              </div>
            ))}
          </div>
        )}
      </Card>
    </>
  );
}
