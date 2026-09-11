"use client";

import { useEffect, useMemo, useState } from "react";
import { ChevronRight, Plus, Search, SlidersHorizontal, X } from "lucide-react";
import { ApiError, devicesApi } from "../../lib/api";
import type { DeviceResponse, DeviceType } from "../../lib/types";
import { deviceDisplayName, deviceTypeIcon, deviceTypeLabel } from "../../lib/device-meta";
import { ErrorBlock, LoadingBlock, Risk } from "../ui/Shared";
import type { PageCtx } from "../../lib/app-ctx";

type RiskBucket = "all" | "normal" | "caution" | "danger";

function bucketOf(d: DeviceResponse): RiskBucket {
  const level = d.latest_risk?.risk_level;
  if (level === "high" || level === "critical") return "danger";
  if (level === "medium") return "caution";
  return "normal";
}

export default function Devices({ ctx }: { ctx: PageCtx }) {
  const [devices, setDevices] = useState<DeviceResponse[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [bucket, setBucket] = useState<RiskBucket>("all");
  const [showAdd, setShowAdd] = useState(false);

  async function load() {
    setError(null);
    try {
      setDevices(await devicesApi.list(ctx.homeId));
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "기기 목록을 불러오지 못했습니다.");
    }
  }

  useEffect(() => {
    load();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ctx.homeId]);

  const filtered = useMemo(() => {
    if (!devices) return [];
    return devices.filter((d) => {
      if (bucket !== "all" && bucketOf(d) !== bucket) return false;
      if (search.trim()) {
        const q = search.trim().toLowerCase();
        const hay = `${deviceDisplayName(d)} ${d.ip} ${d.vendor ?? ""} ${d.model ?? ""}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [devices, bucket, search]);

  const counts = useMemo(() => {
    const all = devices ?? [];
    return {
      all: all.length,
      normal: all.filter((d) => bucketOf(d) === "normal").length,
      caution: all.filter((d) => bucketOf(d) === "caution").length,
      danger: all.filter((d) => bucketOf(d) === "danger").length,
    };
  }, [devices]);

  if (error) return <ErrorBlock message={error} onRetry={load} />;
  if (!devices) return <LoadingBlock label="기기 목록을 불러오는 중이에요" />;

  return (
    <>
      <div className="page-head">
        <div>
          <p className="overline">MY DEVICES</p>
          <h1>기기 관리</h1>
          <p>우리 집 네트워크에 등록된 기기 {devices.length}대를 관리합니다.</p>
        </div>
        <button className="primary" onClick={() => setShowAdd(true)}>
          <Plus /> 기기 등록
        </button>
      </div>

      <div className="toolbar">
        <div className="search">
          <Search />
          <input placeholder="기기명, IP, 제조사 검색" value={search} onChange={(e) => setSearch(e.target.value)} />
        </div>
        <div className="filter-tabs">
          {(
            [
              ["all", `전체 ${counts.all}`],
              ["normal", `정상 ${counts.normal}`],
              ["caution", `주의 ${counts.caution}`],
              ["danger", `위험 ${counts.danger}`],
            ] as [RiskBucket, string][]
          ).map(([key, label]) => (
            <button key={key} className={bucket === key ? "on" : ""} onClick={() => setBucket(key)}>
              {label}
            </button>
          ))}
        </div>
        <button className="icon-square" aria-label="정렬/필터">
          <SlidersHorizontal />
        </button>
      </div>

      {filtered.length === 0 ? (
        <p style={{ fontSize: 11, color: "var(--muted)" }}>
          {devices.length === 0 ? "아직 등록된 기기가 없어요. 스캔을 실행하거나 직접 등록해보세요." : "조건에 맞는 기기가 없어요."}
        </p>
      ) : (
        <div className="device-grid">
          {filtered.map((d) => {
            const Icon = deviceTypeIcon(d.device_type);
            const b = bucketOf(d);
            return (
              <button className="device-card" key={d.id} onClick={() => ctx.go({ name: "device", deviceId: d.id })}>
                <div className="device-card-top">
                  <span className={"device-ico " + (b === "danger" ? "red" : b === "caution" ? "amber" : "green")}>
                    <Icon />
                  </span>
                  {d.latest_risk && <Risk level={d.latest_risk.risk_level} score={d.latest_risk.display_score} />}
                </div>
                <h3>{deviceDisplayName(d)}</h3>
                <p>
                  {d.vendor ?? "제조사 미확인"} · {deviceTypeLabel(d.device_type)}
                </p>
                <dl>
                  <div>
                    <dt>IP 주소</dt>
                    <dd>{d.ip}</dd>
                  </div>
                  <div>
                    <dt>연결 상태</dt>
                    <dd className="online">
                      <i /> 등록됨
                    </dd>
                  </div>
                </dl>
                <span className="card-link">
                  상세 정보 <ChevronRight />
                </span>
              </button>
            );
          })}
        </div>
      )}

      {showAdd && (
        <AddDeviceModal
          homeId={ctx.homeId}
          onClose={() => setShowAdd(false)}
          onCreated={() => {
            setShowAdd(false);
            load();
          }}
        />
      )}
    </>
  );
}

function AddDeviceModal({
  homeId,
  onClose,
  onCreated,
}: {
  homeId: number;
  onClose: () => void;
  onCreated: () => void;
}) {
  const [ip, setIp] = useState("");
  const [hostname, setHostname] = useState("");
  const [deviceType, setDeviceType] = useState<DeviceType>("unknown");
  const [displayName, setDisplayName] = useState("");
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit() {
    if (!ip.trim()) {
      setError("IP 주소를 입력해주세요.");
      return;
    }
    setPending(true);
    setError(null);
    try {
      await devicesApi.create(homeId, {
        ip: ip.trim(),
        hostname: hostname.trim() || null,
        device_type: deviceType,
        display_name: displayName.trim() || null,
      });
      onCreated();
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "기기를 등록하지 못했습니다.");
    } finally {
      setPending(false);
    }
  }

  return (
    <div
      role="dialog"
      aria-modal="true"
      style={{
        position: "fixed",
        inset: 0,
        background: "#1a253a55",
        overflowY: "auto",
        padding: 24,
        zIndex: 40,
      }}
      onClick={onClose}
    >
      <div
        className="ui-card"
        style={{
          width: "min(92vw, 420px)",
          maxWidth: "100%",
          maxHeight: "calc(100vh - 48px)",
          overflowY: "auto",
          overflowX: "hidden",
          boxSizing: "border-box",
          margin: "0 auto",
        }}
        onClick={(e) => e.stopPropagation()}
      >
        <header>
          <div>
            <small>MANUAL REGISTRATION</small>
            <h2>기기 직접 등록</h2>
          </div>
          <button onClick={onClose} aria-label="닫기">
            <X />
          </button>
        </header>
        <div className="profile-form" style={{ gridTemplateColumns: "1fr", width: "100%", boxSizing: "border-box", minWidth: 0 }}>
          <label style={{ width: "100%", boxSizing: "border-box", minWidth: 0 }}>
            IP 주소 *
            <input value={ip} onChange={(e) => setIp(e.target.value)} placeholder="192.168.0.30" style={{ width: "100%", boxSizing: "border-box" }} />
          </label>
          <label style={{ width: "100%", boxSizing: "border-box", minWidth: 0 }}>
            호스트명
            <input value={hostname} onChange={(e) => setHostname(e.target.value)} placeholder="선택 사항" style={{ width: "100%", boxSizing: "border-box" }} />
          </label>
          <label style={{ width: "100%", boxSizing: "border-box", minWidth: 0 }}>
            기기 이름
            <input value={displayName} onChange={(e) => setDisplayName(e.target.value)} placeholder="선택 사항" style={{ width: "100%", boxSizing: "border-box" }} />
          </label>
          <label style={{ width: "100%", boxSizing: "border-box", minWidth: 0 }}>
            기기 유형
            <select value={deviceType} onChange={(e) => setDeviceType(e.target.value as DeviceType)} style={{ border: "1px solid #e0e4ea", borderRadius: 7, padding: 9, fontSize: 10, width: "100%", boxSizing: "border-box", minWidth: 0 }}>
              <option value="unknown">알 수 없음</option>
              <option value="cctv">IP 카메라</option>
              <option value="smart_speaker">스마트 스피커</option>
              <option value="smart_plug">스마트 플러그</option>
              <option value="smart_appliance">스마트 가전</option>
              <option value="router">라우터 / 허브</option>
            </select>
          </label>
          {error && <p className="field-error">{error}</p>}
          <button className="primary" onClick={submit} disabled={pending} style={{ marginTop: 6 }}>
            {pending ? "등록하는 중..." : "등록하기"}
          </button>
        </div>
      </div>
    </div>
  );
}
