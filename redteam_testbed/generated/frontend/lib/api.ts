/**
 * SafeHome frontend — Backend API 클라이언트(frontend.md 3번 섹션).
 *
 * 모든 시스템 기능은 이 파일을 거쳐 Backend REST API로만 접근한다. RPi/NVD/
 * LLM을 frontend가 직접 호출하지 않는다. `RPI_INTERNAL_TOKEN` 같은 Secret은
 * 이 파일을 포함해 frontend 코드 어디에도 두지 않는다 — 여기서 다루는 유일한
 * 자격증명은 로그인 후 사용자에게 발급된 JWT(access token)뿐이고, 이마저도
 * localStorage에만 있고 코드/로그에 출력하지 않는다.
 */

import type {
  ActionPlanResponse,
  AgentStatusResponse,
  ApiErrorBody,
  ChatbotContextDeleteRequest,
  ChatbotMessageRequest,
  DeviceCreateRequest,
  DeviceResponse,
  DeviceRiskItemsResponse,
  DeviceType,
  DeviceUpdateRequest,
  HomeResponse,
  IssueResolutionResponse,
  IssueStatus,
  LoginResponse,
  NotificationListResponse,
  NotificationResponse,
  NotificationSettingsResponse,
  NotificationSettingsUpdateRequest,
  RiskLevel,
  ScanListResponse,
  ScanResponse,
  SecurityIssueListResponse,
  SecurityIssueResponse,
  StepProgressResponse,
  UserResponse,
} from "./types";

export const API_BASE_URL =
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000";

const TOKEN_KEY = "safehome_access_token";

export function getToken(): string | null {
  if (typeof window === "undefined") return null;
  try {
    return window.localStorage.getItem(TOKEN_KEY);
  } catch {
    return null;
  }
}

export function setToken(token: string | null): void {
  if (typeof window === "undefined") return;
  try {
    if (token) window.localStorage.setItem(TOKEN_KEY, token);
    else window.localStorage.removeItem(TOKEN_KEY);
  } catch {
    // localStorage가 막혀있어도(프라이빗 모드 등) 앱이 죽지 않게 무시한다.
  }
}

/**
 * 사용자에게 그대로 보여줘도 안전한 에러. backend_api의 errors.py는
 * {"detail": "..."} 형태로만 응답하고 Stack Trace/내부 경로/Secret을 절대
 * 포함하지 않는다(errors.py 확인 완료) — 그래도 frontend는 방어적으로
 * 한 번 더 detail만 꺼내 쓰고 나머지 응답 바디는 버린다.
 */
export class ApiError extends Error {
  status: number;
  constructor(status: number, detail: string) {
    super(detail);
    this.status = status;
    this.name = "ApiError";
  }
}

function friendlyMessageFor(status: number, detail?: string): string {
  if (detail && detail.trim()) return detail;
  if (status === 401) return "로그인이 필요하거나 세션이 만료되었습니다.";
  if (status === 403) return "이 작업을 수행할 권한이 없습니다.";
  if (status === 404) return "요청한 정보를 찾을 수 없습니다.";
  if (status === 409) return "요청을 처리할 수 없는 상태입니다.";
  if (status === 502) return "연결된 장치(Agent)에 연결할 수 없습니다.";
  if (status === 503) return "아직 준비되지 않은 기능입니다. 잠시 후 다시 시도해주세요.";
  if (status >= 500) return "서버에 일시적인 문제가 발생했습니다.";
  return "요청을 처리하지 못했습니다.";
}

interface RequestOptions {
  method?: string;
  body?: unknown;
  auth?: boolean;
  signal?: AbortSignal;
}

async function request<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const { method = "GET", body, auth = true, signal } = opts;
  const headers: Record<string, string> = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (auth) {
    const token = getToken();
    if (token) headers["Authorization"] = `Bearer ${token}`;
  }

  let res: Response;
  try {
    res = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      signal,
    });
  } catch {
    // 네트워크 자체가 끊긴 경우(백엔드 다운 등) — 내부 원인(주소/스택)은
    // 노출하지 않고 사용자용 메시지만 던진다.
    throw new ApiError(0, "서버에 연결할 수 없습니다. 네트워크 상태를 확인해주세요.");
  }

  if (res.status === 204) {
    return undefined as T;
  }

  const text = await res.text();
  let parsed: unknown = undefined;
  if (text) {
    try {
      parsed = JSON.parse(text);
    } catch {
      parsed = undefined;
    }
  }

  if (!res.ok) {
    const body = parsed as ApiErrorBody | undefined;
    if (auth && res.status === 401) {
      setToken(null);
    }
    throw new ApiError(res.status, friendlyMessageFor(res.status, body?.detail));
  }

  return parsed as T;
}

// ---------------------------------------------------------------------------
// auth
// ---------------------------------------------------------------------------

export const authApi = {
  signup: (email: string, password: string) =>
    request<UserResponse>("/api/auth/signup", { method: "POST", body: { email, password }, auth: false }),
  login: (email: string, password: string, rememberMe: boolean) =>
    request<LoginResponse>("/api/auth/login", {
      method: "POST",
      body: { email, password, remember_me: rememberMe },
      auth: false,
    }),
  logout: () => request<void>("/api/auth/logout", { method: "POST" }),
  requestPasswordReset: (email: string) =>
    request<void>("/api/auth/password-reset/request", { method: "POST", body: { email }, auth: false }),
  confirmPasswordReset: (token: string, newPassword: string) =>
    request<void>("/api/auth/password-reset/confirm", {
      method: "POST",
      body: { token, new_password: newPassword },
      auth: false,
    }),
};

// ---------------------------------------------------------------------------
// users
// ---------------------------------------------------------------------------

export const usersApi = {
  me: () => request<UserResponse>("/api/users/me"),
  updateMe: (timezone: string) =>
    request<UserResponse>("/api/users/me", { method: "PATCH", body: { timezone } }),
  deleteMe: () => request<void>("/api/users/me", { method: "DELETE" }),
  getNotificationSettings: () =>
    request<NotificationSettingsResponse>("/api/users/me/notification-settings"),
  updateNotificationSettings: (patch: NotificationSettingsUpdateRequest) =>
    request<NotificationSettingsResponse>("/api/users/me/notification-settings", {
      method: "PATCH",
      body: patch,
    }),
};

// ---------------------------------------------------------------------------
// homes
// ---------------------------------------------------------------------------

export const homesApi = {
  list: () => request<HomeResponse[]>("/api/homes"),
  create: (name: string) => request<HomeResponse>("/api/homes", { method: "POST", body: { name } }),
  update: (homeId: number, patch: { name?: string; active_probing_consent?: boolean; rpi_ip_address?: string | null }) =>
    request<HomeResponse>(`/api/homes/${homeId}`, { method: "PATCH", body: patch }),
  getAgentStatus: (homeId: number) =>
    request<AgentStatusResponse>(`/api/homes/${homeId}/agent-status`),
};

// ---------------------------------------------------------------------------
// devices
// ---------------------------------------------------------------------------

export const devicesApi = {
  list: (homeId: number, params?: { search?: string; deviceType?: DeviceType }) => {
    const qs = new URLSearchParams();
    if (params?.search) qs.set("search", params.search);
    if (params?.deviceType) qs.set("device_type", params.deviceType);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<DeviceResponse[]>(`/api/homes/${homeId}/devices${suffix}`);
  },
  create: (homeId: number, payload: DeviceCreateRequest) =>
    request<DeviceResponse>(`/api/homes/${homeId}/devices`, { method: "POST", body: payload }),
  get: (deviceId: number) => request<DeviceResponse>(`/api/devices/${deviceId}`),
  update: (deviceId: number, payload: DeviceUpdateRequest) =>
    request<DeviceResponse>(`/api/devices/${deviceId}`, { method: "PATCH", body: payload }),
  riskItems: (deviceId: number) =>
    request<DeviceRiskItemsResponse>(`/api/devices/${deviceId}/risk-items`),
};

// ---------------------------------------------------------------------------
// scan
// ---------------------------------------------------------------------------

export const scanApi = {
  start: (homeId: number) =>
    request<ScanResponse>(`/api/homes/${homeId}/scans`, { method: "POST", body: {} }),
  get: (scanId: string) => request<ScanResponse>(`/api/scans/${scanId}`),
  listForHome: (homeId: number) => request<ScanListResponse>(`/api/homes/${homeId}/scans`),
  cancel: (scanId: string) => request<ScanResponse>(`/api/scans/${scanId}/cancel`, { method: "POST" }),
};

// ---------------------------------------------------------------------------
// security issues / risk / guide
// ---------------------------------------------------------------------------

export const securityIssuesApi = {
  listForHome: (homeId: number, params?: { severity?: RiskLevel; status?: IssueStatus }) => {
    const qs = new URLSearchParams();
    if (params?.severity) qs.set("severity", params.severity);
    if (params?.status) qs.set("status", params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    return request<SecurityIssueListResponse>(`/api/homes/${homeId}/security-issues${suffix}`);
  },
  get: (issueId: string) => request<SecurityIssueResponse>(`/api/security-issues/${issueId}`),
  getResolution: (issueId: string) =>
    request<IssueResolutionResponse | null>(`/api/security-issues/${issueId}/resolution`),
  getGuide: (issueId: string) => request<ActionPlanResponse>(`/api/security-issues/${issueId}/guide`),
};

export const actionStepsApi = {
  updateProgress: (stepId: number, completed: boolean) =>
    request<StepProgressResponse>(`/api/action-steps/${stepId}/progress`, {
      method: "POST",
      body: { completed },
    }),
};

// ---------------------------------------------------------------------------
// notifications
// ---------------------------------------------------------------------------

export const notificationsApi = {
  list: () => request<NotificationListResponse>("/api/notifications"),
  markRead: (id: number, isRead: boolean) =>
    request<NotificationResponse>(`/api/notifications/${id}`, {
      method: "PATCH",
      body: { is_read: isRead },
    }),
};

// ---------------------------------------------------------------------------
// chatbot (SSE) — frontend.md 6번 섹션: chunk 하나가 완전한 event라고
// 가정하지 않고 버퍼링 후 이벤트 경계("\n\n")로 분리한다. 정상 종료는
// "data: [DONE]".
// ---------------------------------------------------------------------------

export interface ChatStreamHandlers {
  onChunk: (text: string) => void;
  onDone: () => void;
  onError: (message: string) => void;
}

export function streamChatMessage(
  payload: ChatbotMessageRequest,
  handlers: ChatStreamHandlers,
  signal?: AbortSignal
): void {
  (async () => {
    let res: Response;
    try {
      const headers: Record<string, string> = { "Content-Type": "application/json" };
      const token = getToken();
      if (token) headers["Authorization"] = `Bearer ${token}`;
      res = await fetch(`${API_BASE_URL}/api/chatbot/messages`, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal,
      });
    } catch {
      handlers.onError("서버에 연결할 수 없습니다. 네트워크 상태를 확인해주세요.");
      return;
    }

    const contentType = res.headers.get("content-type") ?? "";

    if (!res.ok || !contentType.includes("text/event-stream")) {
      // chatbot 모듈이 아직 없으면 backend_api가 일반 JSON 503으로 응답한다
      // (dependencies.py의 지연 import 실패 -> ServiceUnavailableError).
      // 이 경우 SSE로 취급하지 않고 평범한 에러로 표시한다.
      const text = await res.text().catch(() => "");
      let detail = "";
      try {
        detail = (JSON.parse(text) as ApiErrorBody).detail ?? "";
      } catch {
        detail = "";
      }
      handlers.onError(friendlyMessageFor(res.status, detail));
      return;
    }

    if (!res.body) {
      handlers.onError("응답을 읽을 수 없습니다.");
      return;
    }

    const reader = res.body.getReader();
    const decoder = new TextDecoder("utf-8");
    let buffer = "";
    try {
      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        let boundary = buffer.indexOf("\n\n");
        while (boundary !== -1) {
          const rawEvent = buffer.slice(0, boundary);
          buffer = buffer.slice(boundary + 2);

          const dataLines = rawEvent
            .split("\n")
            .filter((line) => line.startsWith("data:"))
            .map((line) => line.slice(5).replace(/^ /, ""));
          const data = dataLines.join("\n");

          if (data.length > 0) {
            if (data === "[DONE]") {
              handlers.onDone();
              return;
            }
            handlers.onChunk(data);
          }
          boundary = buffer.indexOf("\n\n");
        }
      }
      // 스트림이 [DONE] 없이 그냥 끊긴 경우도 완료로 처리한다(연결 종료 자체가
      // 신호) — 무한 로딩 상태로 남기지 않는다.
      handlers.onDone();
    } catch (err) {
      if ((err as { name?: string })?.name === "AbortError") return;
      handlers.onError("응답을 받는 중 연결이 끊어졌습니다.");
    }
  })();
}

export function deleteChatContext(payload: ChatbotContextDeleteRequest) {
  return request<void>("/api/chatbot/context", { method: "DELETE", body: payload });
}
