"use client";

/**
 * uiux/app/page.tsx의 Card / Risk / Stat / Feed / Info를 그대로 이식한
 * 공통 컴포넌트 + frontend가 추가한 상태 표시 컴포넌트(StateBlock 등,
 * frontend.md 7번 섹션 "State Handling": Loading/Success/Empty/Error).
 *
 * 새 디자인을 만들지 않고 기존 클래스(.ui-card/.risk/.stat/...)만 재사용한다.
 */

import { ReactNode } from "react";
import { AlertTriangle, ChevronRight, Loader2, Inbox, type LucideIcon } from "lucide-react";
import type { Confidence, RiskLevel } from "../../lib/types";

export function Card({
  title,
  kicker,
  action,
  onAction,
  children,
}: {
  title: string;
  kicker?: string;
  action?: string;
  onAction?: () => void;
  children: ReactNode;
}) {
  return (
    <section className="ui-card">
      <header>
        <div>
          {kicker && <small>{kicker}</small>}
          <h2>{title}</h2>
        </div>
        {action && (
          <button onClick={onAction}>
            {action} <ChevronRight />
          </button>
        )}
      </header>
      {children}
    </section>
  );
}

/** display_level(safe/warning/danger)을 우선 쓰고, 없으면 risk_level에서
 * 파생한다 — risk_score/risk_level 자체는 절대 여기서 계산하지 않는다
 * (analysis/backend_api가 이미 계산해 준 값을 한글 배지로만 옮긴다). */
export function riskLevelToKorean(level: RiskLevel): string {
  return { critical: "매우 위험", high: "위험", medium: "주의", low: "정상" }[level];
}

export function riskLevelToTone(level: RiskLevel): "red" | "amber" | "green" {
  if (level === "critical" || level === "high") return "red";
  if (level === "medium") return "amber";
  return "green";
}

export function Risk({ level, score }: { level: RiskLevel; score: number }) {
  const tone = riskLevelToTone(level);
  return (
    <span className={"risk " + tone}>
      {Math.round(score)}점 · {riskLevelToKorean(level)}
    </span>
  );
}

export function Stat({
  icon: Icon,
  label,
  value,
  note,
  tone,
}: {
  icon: LucideIcon;
  label: string;
  value: string;
  note: string;
  tone: string;
}) {
  return (
    <div className="stat">
      <span className={"stat-icon " + tone}>
        <Icon />
      </span>
      <div>
        <small>{label}</small>
        <b>{value}</b>
        <em>{note}</em>
      </div>
    </div>
  );
}

export function Feed({
  tone,
  title,
  text,
  time,
}: {
  tone: string;
  title: string;
  text: string;
  time: string;
}) {
  return (
    <div className="feed-item">
      <i className={tone} />
      <div>
        <b>{title}</b>
        <p>{text}</p>
        <small>{time}</small>
      </div>
    </div>
  );
}

export function Info({ rows }: { rows: [string, string][] }) {
  return (
    <dl className="info">
      {rows.map((r) => (
        <div key={r[0]}>
          <dt>{r[0]}</dt>
          <dd>{r[1]}</dd>
        </div>
      ))}
    </dl>
  );
}

/** confirmed/likely/unknown 배지. UNKNOWN을 확정된 취약점처럼 보이지 않게
 * 별도 톤을 준다(frontend.md 5번 섹션). */
export function ConfidenceBadge({ confidence }: { confidence: Confidence }) {
  const label = { confirmed: "확인됨", likely: "가능성 높음", unknown: "미확인" }[confidence];
  return <i className={"confidence-pill" + (confidence === "unknown" ? " unknown" : "")}>{label}</i>;
}

export function LoadingBlock({ label = "불러오는 중이에요" }: { label?: string }) {
  return (
    <div className="state-block">
      <span className="spinner" />
      <b>{label}</b>
    </div>
  );
}

export function EmptyBlock({
  title,
  desc,
  action,
  onAction,
}: {
  title: string;
  desc?: string;
  action?: string;
  onAction?: () => void;
}) {
  return (
    <div className="state-block">
      <Inbox />
      <b>{title}</b>
      {desc && <p>{desc}</p>}
      {action && (
        <button className="secondary retry" onClick={onAction}>
          {action}
        </button>
      )}
    </div>
  );
}

export function ErrorBlock({
  message,
  onRetry,
}: {
  message: string;
  onRetry?: () => void;
}) {
  return (
    <div className="state-block error">
      <AlertTriangle />
      <b>문제가 발생했어요</b>
      <p>{message}</p>
      {onRetry && (
        <button className="secondary retry" onClick={onRetry}>
          다시 시도
        </button>
      )}
    </div>
  );
}

export { Loader2 };
