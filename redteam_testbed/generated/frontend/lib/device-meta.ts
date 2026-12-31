import { Camera, Plug, Router, Smartphone, Speaker, Tv } from "lucide-react";
import type { DeviceType } from "./types";

export function deviceTypeIcon(type: DeviceType) {
  switch (type) {
    case "cctv":
      return Camera;
    case "smart_speaker":
      return Speaker;
    case "smart_plug":
      return Plug;
    case "smart_appliance":
      return Tv;
    case "router":
      return Router;
    default:
      return Smartphone;
  }
}

export function deviceTypeLabel(type: DeviceType): string {
  return {
    cctv: "IP 카메라",
    smart_speaker: "스마트 스피커",
    smart_plug: "스마트 플러그",
    smart_appliance: "스마트 가전",
    router: "라우터 / 허브",
    unknown: "알 수 없음",
  }[type];
}

export function deviceDisplayName(d: { display_name: string | null; hostname: string | null; ip: string }): string {
  return d.display_name || d.hostname || d.ip;
}

export function formatRelativeTime(iso: string): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return iso;
  const diffMs = Date.now() - then;
  const min = Math.floor(diffMs / 60000);
  if (min < 1) return "방금 전";
  if (min < 60) return `${min}분 전`;
  const hour = Math.floor(min / 60);
  if (hour < 24) return `${hour}시간 전`;
  const day = Math.floor(hour / 24);
  if (day < 7) return `${day}일 전`;
  return new Date(iso).toLocaleDateString("ko-KR");
}

export function formatDateTime(iso: string | null): string {
  if (!iso) return "-";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleString("ko-KR", {
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
  });
}
