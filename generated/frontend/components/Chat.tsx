"use client";

import { useEffect, useRef, useState } from "react";
import { ChevronRight, X } from "lucide-react";
import { streamChatMessage } from "../lib/api";
import type { ChatTarget } from "../lib/app-ctx";
import { SafeHomeMascot } from "./ui/SafeHomeMascot";

interface ChatMessage {
  role: "user" | "assistant" | "system";
  text: string;
  streaming?: boolean;
}

/**
 * frontend.md 6번 섹션: device_id(및 issue_id/step_id) 단위 문맥으로
 * Backend Chatbot SSE와 연결한다. 다른 기기/이슈/단계 문맥을 혼입하지
 * 않도록, target이 바뀌면(App.tsx가 device_id가 다를 때 컴포넌트를
 * 새로 마운트한다) 메시지 목록을 새로 시작한다.
 */
export default function Chat({ close, target }: { close: () => void; target: ChatTarget | null }) {
  const [msgs, setMsgs] = useState<ChatMessage[]>([
    { role: "assistant", text: target?.stepId ? "이 단계에서 무엇이 어려우신가요?" : "무엇을 도와드릴까요?" },
  ]);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => () => abortRef.current?.abort(), []);

  function send(text?: string) {
    const message = (text ?? input).trim();
    if (!message || sending) return;
    setInput("");
    setMsgs((prev) => [...prev, { role: "user", text: message }, { role: "assistant", text: "", streaming: true }]);
    setSending(true);

    const controller = new AbortController();
    abortRef.current = controller;

    streamChatMessage(
      {
        message,
        device_id: target?.deviceId ?? null,
        issue_id: target?.issueId ?? null,
        step_id: target?.stepId ?? null,
      },
      {
        onChunk: (chunk) => {
          setMsgs((prev) => {
            const next = [...prev];
            const last = next[next.length - 1];
            if (last?.streaming) next[next.length - 1] = { ...last, text: last.text + chunk };
            return next;
          });
        },
        onDone: () => {
          setMsgs((prev) => {
            const next = [...prev];
            const last = next[next.length - 1];
            if (last?.streaming) next[next.length - 1] = { ...last, streaming: false };
            return next;
          });
          setSending(false);
        },
        onError: (message) => {
          setMsgs((prev) => {
            const next = [...prev];
            const last = next[next.length - 1];
            if (last?.streaming) next[next.length - 1] = { role: "assistant", text: message };
            else next.push({ role: "assistant", text: message });
            return next;
          });
          setSending(false);
        },
      },
      controller.signal
    );
  }

  return (
    <aside className="chat">
      <header>
        <span>
          <SafeHomeMascot variant="chat" size="medium" animate={false} /> 보안 도우미
        </span>
        <button onClick={close} aria-label="닫기">
          <X />
        </button>
      </header>
      {target?.label && (
        <div className="chat-context">
          <small>현재 보고 있는 내용</small>
          <b>{target.label}</b>
        </div>
      )}
      <div className="messages">
        {msgs.length === 1 && (
          <div className="chat-hero">
            <SafeHomeMascot variant="chat" size="large" />
          </div>
        )}
        {msgs.map((m, i) => (
          <p className={m.role === "user" ? "mine" : ""} key={i}>
            {m.text || (m.streaming ? "..." : "")}
          </p>
        ))}
      </div>
      <div className="quick">
        {["설정 메뉴를 찾을 수 없어요", "이 기능을 꺼도 괜찮나요?"].map((x) => (
          <button key={x} onClick={() => setInput(x)}>
            {x}
          </button>
        ))}
      </div>
      <div className="chat-input">
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && send()}
          placeholder="궁금한 내용을 입력하세요"
          disabled={sending}
        />
        <button onClick={() => send()} disabled={sending} aria-label="전송">
          <ChevronRight />
        </button>
      </div>
    </aside>
  );
}
