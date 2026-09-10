import type { Route } from "./routes";
import type { HomeResponse } from "./types";

export interface ChatTarget {
  deviceId?: number;
  issueId?: string;
  stepId?: number;
  label?: string;
}

/** 화면 컴포넌트들이 공통으로 필요로 하는 것들을 모아 prop drilling을
 * 줄인 컨텍스트 묶음이다(HTTP DTO가 아닌 순수 화면용 ViewModel — frontend.md
 * 5번 섹션에서 허용하는 "화면 전용 ViewModel"). */
export interface PageCtx {
  homeId: number;
  home: HomeResponse;
  go: (route: Route) => void;
  openChat: (target?: ChatTarget) => void;
  refreshHome: () => Promise<void>;
}
