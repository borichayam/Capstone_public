/**
 * SafeHome frontend — HTTP DTO 타입.
 *
 * 이 파일은 `generated/api/schemas.py`(그리고 그걸로 생성되는
 * `generated/api/openapi.json`)를 그대로 옮겨 적은 타입 정의다. 계약을
 * 재정의하는 것이 아니라 그 계약을 TypeScript에서 안전하게 쓰기 위한
 * 얇은 반영일 뿐이며, 필드를 추가/변경하려면 반드시 backend_api의
 * schemas.py가 먼저 바뀌어야 한다(CLAUDE.md 5번 섹션 계약 변경 절차).
 *
 * 화면 전용 파생 값(ViewModel)은 이 파일이 아니라 각 컴포넌트/훅에 둔다
 * (frontend.md: "그 위에 화면 전용 ViewModel을 얹는 것은 허용한다").
 */

export type DeviceType =
  | "cctv"
  | "smart_speaker"
  | "smart_plug"
  | "smart_appliance"
  | "router"
  | "unknown";

export type RiskLevel = "critical" | "high" | "medium" | "low";

export type Confidence = "confirmed" | "likely" | "unknown";

export type IssueStatus = "open" | "resolved";

export type ActionPriority = "required" | "recommended";

export type ScanJobStatus = "queued" | "running" | "completed" | "failed" | "cancelled";

export interface ApiErrorBody {
  detail?: string;
  errors?: { loc: (string | number)[]; msg: string; type: string }[];
}

export interface UserResponse {
  id: number;
  email: string;
  timezone: string;
  created_at: string;
}

export interface LoginResponse {
  access_token: string;
  token_type: string;
  expires_in: number;
}

export interface NotificationSettingsResponse {
  notify_high_risk_found: boolean;
  notify_new_device: boolean;
  notify_scan_completed: boolean;
  notify_rpi_agent_status: boolean;
}

export interface NotificationSettingsUpdateRequest {
  notify_high_risk_found?: boolean | null;
  notify_new_device?: boolean | null;
  notify_scan_completed?: boolean | null;
  notify_rpi_agent_status?: boolean | null;
}

export interface HomeResponse {
  id: number;
  name: string;
  active_probing_consent: boolean;
  rpi_ip_address: string | null;
  created_at: string;
}

export interface RiskAssessmentResponse {
  device_id: number;
  scan_result_id: number;
  risk_score: number;
  risk_level: RiskLevel;
  display_score: number;
  display_level: string;
  risk_calculation_version: string;
  assessed_at: string;
}

export interface DeviceResponse {
  id: number;
  home_id: number;
  ip: string;
  mac: string | null;
  hostname: string | null;
  device_type: DeviceType;
  vendor: string | null;
  model: string | null;
  firmware_version: string | null;
  display_name: string | null;
  first_seen_at: string;
  last_seen_at: string;
  latest_risk: RiskAssessmentResponse | null;
}

export interface DeviceBrief {
  id: number;
  ip: string;
  display_name: string | null;
  hostname: string | null;
  device_type: DeviceType;
  vendor: string | null;
  model: string | null;
}

export interface DeviceCreateRequest {
  ip: string;
  mac?: string | null;
  hostname?: string | null;
  device_type?: DeviceType;
  display_name?: string | null;
}

export interface DeviceUpdateRequest {
  display_name: string;
}

export interface RiskItemResponse {
  item_number: number;
  raw_value: number;
  confidence: Confidence;
  scoring_rule_version: string;
  computed_at: string;
}

export interface DeviceRiskItemsResponse {
  device_id: number;
  risk_items: RiskItemResponse[];
  latest_risk: RiskAssessmentResponse | null;
}

export interface ScanResponse {
  scan_id: string;
  home_id: number;
  status: ScanJobStatus;
  stage: string | null;
  target_scope: string;
  error: string | null;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
}

export interface ScanListResponse {
  scans: ScanResponse[];
}

export interface AgentStatusResponse {
  home_id: number;
  ip_address: string | null;
  last_heartbeat_at: string | null;
  agent_version: string | null;
  online: boolean;
}

export interface SecurityIssueResponse {
  id: string;
  device_id: number;
  device: DeviceBrief | null;
  item_number: number;
  title: string;
  severity: RiskLevel;
  display_severity: string;
  confidence: Confidence;
  description: string;
  possible_impacts: string[];
  evidence: string;
  detection_method: string | null;
  affected_port: number | null;
  affected_service: string | null;
  detected_at: string;
  status: IssueStatus;
}

export interface SecurityIssueListResponse {
  issues: SecurityIssueResponse[];
}

export interface IssueResolutionResponse {
  issue_id: string;
  resolved: boolean;
  verified_scan_result_id: number | null;
  resolved_at: string;
}

export interface StepProgressResponse {
  step_id: number;
  user_id: number;
  completed: boolean;
  completed_at: string | null;
}

export interface ActionStepResponse {
  id: number;
  issue_id: string;
  step_order: number;
  title: string;
  description: string;
  estimated_minutes: number | null;
  difficulty: string | null;
  priority: ActionPriority;
  my_progress: StepProgressResponse | null;
}

export interface ActionPlanResponse {
  issue_id: string;
  steps: ActionStepResponse[];
}

export interface NotificationResponse {
  id: number;
  user_id: number;
  home_id: number | null;
  type: string;
  message: string;
  related_entity_id: string | null;
  is_read: boolean;
  created_at: string;
}

export interface NotificationListResponse {
  notifications: NotificationResponse[];
}

export interface ChatbotMessageRequest {
  message: string;
  device_id?: number | null;
  issue_id?: string | null;
  step_id?: number | null;
}

export interface ChatbotContextDeleteRequest {
  device_id?: number | null;
}
