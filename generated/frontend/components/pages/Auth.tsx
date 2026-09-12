"use client";

import { useState } from "react";
import {
  ArrowLeft,
  CheckCircle2,
  Eye,
  EyeOff,
  LockKeyhole,
  Mail,
  ShieldCheck,
} from "lucide-react";
import { authApi, ApiError } from "../../lib/api";
import { SafeHomeMascot, type MascotMotion, type MascotPose, type MascotVariant } from "../ui/SafeHomeMascot";

type AuthMode = "login" | "signup" | "forgot";

export default function Auth({ onLogin }: { onLogin: (token: string) => void }) {
  const [mode, setMode] = useState<AuthMode>("login");
  const [show, setShow] = useState(false);
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [rememberMe, setRememberMe] = useState(false);
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [emailFocused, setEmailFocused] = useState(false);
  const [passwordFocused, setPasswordFocused] = useState(false);
  const [succeeded, setSucceeded] = useState(false);

  // 로그인 성공 직후 곧바로 화면이 전환돼(App.tsx가 즉시 대시보드로 넘김)
  // 축하 모션이 보일 틈이 없어서, 아주 짧게 성공 상태를 보여준 다음 넘긴다.
  function finishLogin(token: string): Promise<void> {
    setSucceeded(true);
    return new Promise((resolve) => {
      setTimeout(() => {
        onLogin(token);
        resolve();
      }, 650);
    });
  }

  async function submit() {
    setError(null);
    setNotice(null);
    if (!email || !password) {
      setError("이메일과 비밀번호를 입력해주세요.");
      return;
    }
    setPending(true);
    try {
      if (mode === "signup") {
        await authApi.signup(email, password);
        const login = await authApi.login(email, password, rememberMe);
        await finishLogin(login.access_token);
      } else if (mode === "login") {
        const login = await authApi.login(email, password, rememberMe);
        await finishLogin(login.access_token);
      } else {
        await authApi.requestPasswordReset(email);
        setNotice("가입하신 이메일이 맞다면 재설정 안내를 보냈어요.");
      }
    } catch (e) {
      setError(e instanceof ApiError ? e.message : "요청을 처리하지 못했습니다.");
    } finally {
      setPending(false);
    }
  }

  // 로그인 화면 전용 캐릭터 반응 — 다른 화면의 variant 매핑(위험도 등)은
  // 건드리지 않고, 이 화면 안에서만 pose/motion을 얹어 표정을 바꾼다.
  const authVisual: { variant: MascotVariant; pose: MascotPose; motion?: MascotMotion; celebrate?: boolean } = succeeded
    ? { variant: "success", pose: "normal", celebrate: true }
    : pending
    ? { variant: "welcome", pose: "normal", motion: "loading" }
    : error
    ? { variant: "welcome", pose: "confused", motion: "confused" }
    : passwordFocused && mode !== "forgot"
    ? { variant: "welcome", pose: show ? "peek" : "eyesCovered" }
    : emailFocused
    ? { variant: "welcome", pose: "typing" }
    : { variant: "welcome", pose: "normal" };

  return (
    <main className="auth">
      <section className="auth-brand">
        <div className="auth-orb">
          <SafeHomeMascot
            variant={authVisual.variant}
            pose={authVisual.pose}
            motion={authVisual.motion}
            celebrate={authVisual.celebrate}
            size="xlarge"
          />
        </div>
        <p className="overline">HOME IoT SECURITY</p>
        <h1>
          우리 집의 모든 기기를
          <br />
          더 안전하게.
        </h1>
        <p>
          복잡한 보안 정보는 쉽게,
          <br />
          필요한 조치는 한 단계씩 알려드릴게요.
        </p>
        <div className="auth-points">
          <span>
            <CheckCircle2 />
            자동 기기 탐지
          </span>
          <span>
            <CheckCircle2 />
            실시간 위험 분석
          </span>
          <span>
            <CheckCircle2 />
            맞춤형 해결 가이드
          </span>
        </div>
      </section>
      <section className="auth-form-wrap">
        <div className="auth-form">
          <div className="auth-mobile-logo">
            <ShieldCheck />
            <b>SafeHome</b>
          </div>
          {mode === "forgot" ? (
            <>
              <button className="back-link" onClick={() => setMode("login")}>
                <ArrowLeft /> 로그인으로
              </button>
              <h2>비밀번호를 잊으셨나요?</h2>
              <p className="form-desc">가입한 이메일을 입력하면 재설정 링크를 보내드려요.</p>
              <label>이메일</label>
              <div className="input-wrap">
                <Mail />
                <input
                  placeholder="example@email.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  onFocus={() => setEmailFocused(true)}
                  onBlur={() => setEmailFocused(false)}
                />
              </div>
              {error && <p className="field-error">{error}</p>}
              {notice && <p className="inline-error" style={{ color: "#2f9676", background: "#e9f7f1", borderColor: "#cdeade" }}>{notice}</p>}
              <button className="primary wide" onClick={submit} disabled={pending}>
                {pending ? "보내는 중..." : "재설정 링크 받기"}
              </button>
            </>
          ) : (
            <>
              <p className="overline">{mode === "login" ? "WELCOME BACK" : "GET STARTED"}</p>
              <h2>{mode === "login" ? "안녕하세요!" : "SafeHome 시작하기"}</h2>
              <p className="form-desc">
                {mode === "login" ? "우리 집의 보안 상태를 확인해보세요." : "간단한 정보로 계정을 만들어보세요."}
              </p>
              <label>이메일</label>
              <div className="input-wrap">
                <Mail />
                <input
                  placeholder="example@email.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  onFocus={() => setEmailFocused(true)}
                  onBlur={() => setEmailFocused(false)}
                />
              </div>
              <label>비밀번호</label>
              <div className="input-wrap">
                <LockKeyhole />
                <input
                  type={show ? "text" : "password"}
                  placeholder="8자 이상 입력해주세요"
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && submit()}
                  onFocus={() => setPasswordFocused(true)}
                  onBlur={() => setPasswordFocused(false)}
                />
                <button type="button" onClick={() => setShow(!show)} aria-label="비밀번호 표시 전환">
                  {show ? <EyeOff /> : <Eye />}
                </button>
              </div>
              {mode === "login" && (
                <div className="form-options">
                  <label>
                    <input
                      type="checkbox"
                      checked={rememberMe}
                      onChange={(e) => setRememberMe(e.target.checked)}
                    />{" "}
                    로그인 유지
                  </label>
                  <button type="button" onClick={() => setMode("forgot")}>
                    비밀번호 찾기
                  </button>
                </div>
              )}
              {error && <p className="field-error">{error}</p>}
              <button className="primary wide" onClick={submit} disabled={pending}>
                {pending ? "처리 중..." : mode === "login" ? "로그인" : "회원가입"}
              </button>
              <p className="switch-auth">
                {mode === "login" ? "아직 계정이 없으신가요?" : "이미 계정이 있으신가요?"}
                <button type="button" onClick={() => setMode(mode === "login" ? "signup" : "login")}>
                  {mode === "login" ? "회원가입" : "로그인"}
                </button>
              </p>
            </>
          )}
        </div>
      </section>
    </main>
  );
}
