/** CLAUDE.md 9번 섹션에 고정된 8개 채점 항목 — analysis가 item_number로만
 * 넘겨주는 값을 화면에 표시할 한글 라벨로만 매핑한다(판정 로직 없음). */
export const RISK_ITEM_LABELS: Record<number, string> = {
  1: "안전한 통신 프로토콜",
  2: "불필요한 서비스 포트",
  3: "취약한 인증정보",
  4: "TLS 버전",
  5: "인증서 유효성 / 신뢰성",
  6: "CVE / CVSS",
  7: "소프트웨어 업데이트",
  8: "EOL(지원 종료)",
};

export function riskItemLabel(itemNumber: number): string {
  return RISK_ITEM_LABELS[itemNumber] ?? `항목 ${itemNumber}`;
}
