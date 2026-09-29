import type { RiskLevel } from "./types";
import type { MascotIntensity, MascotVariant } from "../components/ui/SafeHomeMascot";

/**
 * analysis가 이미 확정한 risk_level을 마스코트 표현으로만 옮긴다 — 새로운
 * 위험도 판정이 아니다(CLAUDE.md 10번 섹션: risk_score/risk_level은
 * analysis만 결정). low→success, medium→warning, high/critical→danger이고,
 * critical만 intensity로 더 강하게 표현해 "위험"과 "매우 위험"을 구분한다.
 */
export function mascotForRiskLevel(level: RiskLevel): { variant: MascotVariant; intensity?: MascotIntensity } {
  if (level === "low") return { variant: "success" };
  if (level === "medium") return { variant: "warning" };
  if (level === "high") return { variant: "danger", intensity: "normal" };
  return { variant: "danger", intensity: "critical" };
}
