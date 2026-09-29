/** uiux/app/page.tsx의 `Page` 상태 기반 네비게이션 구조를 그대로 유지하되
 * (SPA 내부 상태 전환, URL 라우팅으로 재설계하지 않음), 실제 데이터 연동을
 * 위해 각 화면이 필요로 하는 id를 함께 들고 다니도록 살짝 확장한 타입이다. */
export type Route =
  | { name: "dashboard" }
  | { name: "scan" }
  | { name: "devices" }
  | { name: "device"; deviceId: number }
  | { name: "vulnerabilities" }
  | { name: "vulnerability"; issueId: string }
  | { name: "guides" }
  | { name: "guide"; deviceId: number }
  | { name: "action"; issueId: string }
  | { name: "settings" };

export type RouteName = Route["name"];

export function parentSection(route: Route): RouteName {
  switch (route.name) {
    case "dashboard":
    case "scan":
      return "dashboard";
    case "devices":
    case "device":
      return "devices";
    case "vulnerabilities":
    case "vulnerability":
      return "vulnerabilities";
    case "guides":
    case "guide":
    case "action":
      return "guides";
    default:
      return "settings";
  }
}
