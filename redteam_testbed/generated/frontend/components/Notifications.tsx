"use client";

import { useEffect, useState } from "react";
import { X } from "lucide-react";
import { ApiError, notificationsApi } from "../lib/api";
import type { NotificationResponse } from "../lib/types";
import { formatRelativeTime } from "../lib/device-meta";
import { Feed, LoadingBlock } from "./ui/Shared";
import type { Route } from "../lib/routes";

function tone(type: string): string {
  if (type.includes("high_risk")) return "red";
  if (type.includes("scan")) return "green";
  return "blue";
}

export default function Notifications({ close, go }: { close: () => void; go: (r: Route) => void }) {
  const [items, setItems] = useState<NotificationResponse[] | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    notificationsApi
      .list()
      .then((res) => setItems(res.notifications))
      .catch((e) => setError(e instanceof ApiError ? e.message : "알림을 불러오지 못했습니다."));
  }, []);

  async function openAndMarkRead(n: NotificationResponse) {
    if (!n.is_read) {
      try {
        await notificationsApi.markRead(n.id, true);
      } catch {
        // 읽음 처리 실패는 조용히 무시 — 알림 열람 자체를 막지 않는다.
      }
    }
    go({ name: "vulnerabilities" });
    close();
  }

  return (
    <div className="notifications">
      <div>
        <h3>알림</h3>
        <button onClick={close} aria-label="닫기">
          <X />
        </button>
      </div>
      {error && <p className="field-error">{error}</p>}
      {items === null && !error && <LoadingBlock label="불러오는 중" />}
      {items && items.length === 0 && <p style={{ fontSize: 11, color: "var(--muted)" }}>새 알림이 없어요.</p>}
      {items &&
        items.slice(0, 6).map((n) => (
          <button
            key={n.id}
            onClick={() => openAndMarkRead(n)}
            style={{ all: "unset", cursor: "pointer", display: "block", width: "100%", opacity: n.is_read ? 0.55 : 1 }}
          >
            <Feed tone={tone(n.type)} title={n.message} text="" time={formatRelativeTime(n.created_at)} />
          </button>
        ))}
      <button className="notice-all" onClick={() => { go({ name: "vulnerabilities" }); close(); }}>
        모든 알림 보기
      </button>
    </div>
  );
}
