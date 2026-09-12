"use client";

/**
 * "홈뭉치" 캐릭터를 React 컴포넌트로 포팅한 것.
 *
 * 원본: 사용자가 제공한 단일 HTML 목업(캐릭터 디자인 산출물)의 캔버스 픽셀아트
 * 렌더링 로직(그리드 좌표/색상 상수/`buildGrid`/`renderTo`)을 그대로 가져오되,
 * 원본이 3-state(safe/caution/danger)에 자세·눈·배지를 1:1로 묶어뒀던 것을
 * "자세(posture) × 배지(badge)" 두 축으로 분리해 8개 variant로 일반화했다.
 * 여기에 로그인 화면 등 인터랙션이 필요한 곳을 위해 `pose`(순간적인 표정
 * 오버라이드)와 `motion`(순간적인 움직임 오버라이드) 두 축을 추가로 얹었다 —
 * 기존 variant/posture 매핑은 그대로 두고 그 위에 얇게 덧씌우는 방식이라,
 * 이미 다른 화면(Dashboard/DeviceDetail/ScanPage/VulnerabilityDetail)에
 * 연결된 동작은 바뀌지 않는다. 새 캐릭터를 그리지 않고 동일 그리드
 * 좌표계 + 기존 색상 팔레트 안에서만 표정/자세/모션으로 감정을 표현한다.
 */

import { useEffect, useRef, type CSSProperties } from "react";
import { Search } from "lucide-react";

export type MascotVariant =
  | "default"
  | "welcome"
  | "scanning"
  | "success"
  | "warning"
  | "danger"
  | "thinking"
  | "chat";

export type MascotSize = "small" | "medium" | "large" | "xlarge" | "hero";
export type MascotMotion = "idle" | "sway" | "scanning" | "shake" | "loading" | "confused" | "none";
export type MascotIntensity = "normal" | "critical";
/** 로그인 등 인터랙션 화면에서만 쓰는 순간적인 표정 오버라이드. */
export type MascotPose = "normal" | "typing" | "eyesCovered" | "peek" | "loading" | "confused";

const GRID_W = 40;
const GRID_H = 42;
const RENDER_SCALE = 3;

const INK = "#20233D";
const BODY = "#4B5FE8";
const BODY_DARK = "#37409C";
const BODY_LIGHT = "#8B97F5";
const BELLY = "#FFF9EC";
const MINT = "#2FD9A0";
const AMBER = "#F0A73A";
const RED = "#E23B3B";
const EYE_RED = "#FF2E2E";
const EYE_GLOW = "rgba(255,46,46,0.35)";
const CORAL = "#FF8B69";
const DROP = "#8FC7F2";
const WHITE = "#FFFFFF";
const SHADOW = "rgba(32,35,61,0.16)";
const NEUTRAL_BADGE = "#4B5FE8";

type Posture = "calm" | "happy" | "alert" | "scared";
type Badge = "none" | "scan" | "check" | "exclaim" | "cross";

const VARIANT_CONFIG: Record<MascotVariant, { posture: Posture; badge: Badge; badgeColor: string }> = {
  default: { posture: "calm", badge: "none", badgeColor: NEUTRAL_BADGE },
  welcome: { posture: "calm", badge: "none", badgeColor: NEUTRAL_BADGE },
  thinking: { posture: "calm", badge: "none", badgeColor: NEUTRAL_BADGE },
  chat: { posture: "calm", badge: "none", badgeColor: NEUTRAL_BADGE },
  scanning: { posture: "calm", badge: "scan", badgeColor: MINT },
  // "안전"은 무표정이 아니라 확실히 웃는 얼굴이어야 한다는 요청 반영 —
  // calm과 다른 posture(happy)로 분리해 표정 자체가 다르게 그려진다.
  success: { posture: "happy", badge: "check", badgeColor: MINT },
  warning: { posture: "alert", badge: "exclaim", badgeColor: AMBER },
  danger: { posture: "scared", badge: "cross", badgeColor: RED },
};

const EAR_CY: Record<Posture, number> = { calm: 11, happy: 11, alert: 9, scared: 13 };

const DEFAULT_MOTION: Record<MascotVariant, MascotMotion> = {
  default: "sway",
  welcome: "sway",
  thinking: "sway",
  chat: "sway",
  scanning: "scanning",
  success: "sway",
  warning: "shake",
  danger: "shake",
};

const CONFETTI_DOTS: { dx: string; dy: string; delay: string; color: string }[] = [
  { dx: "-26px", dy: "-30px", delay: "0s", color: MINT },
  { dx: "22px", dy: "-34px", delay: ".05s", color: AMBER },
  { dx: "-14px", dy: "-42px", delay: ".1s", color: CORAL },
  { dx: "30px", dy: "-14px", delay: ".08s", color: BODY_LIGHT },
  { dx: "-30px", dy: "-8px", delay: ".15s", color: MINT },
  { dx: "10px", dy: "-46px", delay: ".12s", color: AMBER },
];

type Grid = (string | null)[][];

function blankGrid(): Grid {
  const g: Grid = [];
  for (let y = 0; y < GRID_H; y++) g.push(new Array(GRID_W).fill(null));
  return g;
}

function ellipse(g: Grid, cx: number, cy: number, rx: number, ry: number, color: string) {
  const x0 = Math.max(0, Math.floor(cx - rx - 1));
  const x1 = Math.min(GRID_W - 1, Math.ceil(cx + rx + 1));
  const y0 = Math.max(0, Math.floor(cy - ry - 1));
  const y1 = Math.min(GRID_H - 1, Math.ceil(cy + ry + 1));
  for (let y = y0; y <= y1; y++) {
    for (let x = x0; x <= x1; x++) {
      const dx = (x + 0.5 - cx) / rx;
      const dy = (y + 0.5 - cy) / ry;
      if (dx * dx + dy * dy <= 1) g[y][x] = color;
    }
  }
}

function rectFill(g: Grid, x0: number, y0: number, x1: number, y1: number, color: string) {
  for (let y = y0; y <= y1; y++) {
    for (let x = x0; x <= x1; x++) {
      if (x >= 0 && x < GRID_W && y >= 0 && y < GRID_H) g[y][x] = color;
    }
  }
}

function px(g: Grid, x: number, y: number, color: string) {
  rectFill(g, x, y, x, y, color);
}

function drawBadge(g: Grid, badge: Badge, badgeColor: string) {
  ellipse(g, 20, 35, 5, 5, INK);
  ellipse(g, 20, 35, 4, 4, badgeColor);
  if (badge === "check") {
    rectFill(g, 17, 36, 17, 37, INK);
    rectFill(g, 20, 34, 20, 37, INK);
    rectFill(g, 23, 33, 23, 37, INK);
  } else if (badge === "exclaim") {
    rectFill(g, 20, 33, 20, 36, INK);
    px(g, 20, 38, INK);
  } else if (badge === "cross") {
    px(g, 18, 33, INK); px(g, 19, 34, INK); px(g, 20, 35, INK); px(g, 21, 36, INK); px(g, 22, 37, INK);
    px(g, 22, 33, INK); px(g, 21, 34, INK); px(g, 19, 36, INK); px(g, 18, 37, INK);
  } else if (badge === "scan") {
    // 레이더/와이파이 신호 느낌의 동심 곡선 — "찾는 중"을 배지로 표현
    px(g, 19, 33, INK);
    rectFill(g, 21, 34, 21, 36, INK);
    rectFill(g, 23, 33, 23, 37, INK);
  }
  // "none"이면 배지 외곽선+색상 원만 남고 아이콘 글리프는 없음(아직 판정 전 상태).
}

/**
 * 눈 부위를 앞발로 가린다 — 몸통 아래쪽에 이미 있던 발 모양
 * ellipse(13/27,37, BODY_LIGHT+INK 외곽선)와 정확히 같은 재질/크기를
 * 눈 위치로 옮겨 그린 것뿐이다(새 신체 부위를 만들지 않음).
 * coverage="peek"는 아래로 살짝 내려 눈 윗선이 빼꼼 보이게 한다.
 */
function drawPaws(g: Grid, coverage: "full" | "peek") {
  const cy = coverage === "full" ? 21.5 : 23.3;
  const ry = coverage === "full" ? 3.4 : 2.1;
  ellipse(g, 15, cy, 3.6, ry + 0.7, INK);
  ellipse(g, 25, cy, 3.6, ry + 0.7, INK);
  ellipse(g, 15, cy, 3, ry, BODY_LIGHT);
  ellipse(g, 25, cy, 3, ry, BODY_LIGHT);
}

function buildGrid(variant: MascotVariant, blink: boolean, pose: MascotPose): Grid {
  const cfg = VARIANT_CONFIG[variant];
  const posture = cfg.posture;
  const g = blankGrid();
  const earCy = EAR_CY[posture];
  const innerCy = earCy + 2;

  ellipse(g, 20, 40.5, 9, 1, SHADOW);

  ellipse(g, 9, earCy, 7, 7, INK);
  ellipse(g, 31, earCy, 7, 7, INK);
  ellipse(g, 20, 25, 14, 14, INK);
  ellipse(g, 35, 29, 5, 5, INK);
  ellipse(g, 13, 37, 5, 4, INK);
  ellipse(g, 27, 37, 5, 4, INK);

  ellipse(g, 9, earCy, 6, 6, BODY);
  ellipse(g, 31, earCy, 6, 6, BODY);
  ellipse(g, 20, 25, 13, 13, BODY);
  ellipse(g, 35, 29, 4, 4, BODY_DARK);
  ellipse(g, 13, 37, 4, 3, BODY_LIGHT);
  ellipse(g, 27, 37, 4, 3, BODY_LIGHT);

  ellipse(g, 9, innerCy, 4, 4, INK);
  ellipse(g, 31, innerCy, 4, 4, INK);
  ellipse(g, 9, innerCy, 3, 3, BODY_LIGHT);
  ellipse(g, 31, innerCy, 3, 3, BODY_LIGHT);

  ellipse(g, 20, 30, 10, 9, INK);
  ellipse(g, 20, 30, 9, 8, BELLY);

  // 안테나(항상 네트워크에 귀 기울이는 중이라는 의미, 자세와 무관하게 고정)
  rectFill(g, 9, 3, 9, 5, INK);
  rectFill(g, 31, 3, 31, 5, INK);
  ellipse(g, 9, 2, 2, 2, INK);
  ellipse(g, 31, 2, 2, 2, INK);
  ellipse(g, 9, 2, 1, 1, MINT);
  ellipse(g, 31, 2, 1, 1, MINT);

  // 눈
  if (posture === "scared") {
    ellipse(g, 15, 22, 3, 2.6, EYE_GLOW);
    ellipse(g, 25, 22, 3, 2.6, EYE_GLOW);
    ellipse(g, 15, 22, 2.2, 2.2, EYE_RED);
    ellipse(g, 25, 22, 2.2, 2.2, EYE_RED);
    px(g, 15, 22, "#7A0000");
    px(g, 25, 22, "#7A0000");
  } else if (posture === "happy") {
    // 감은 채 웃는 눈(^‿^) — 위로 휜 작은 화살표 모양
    px(g, 14, 22, INK); px(g, 15, 21, INK); px(g, 16, 22, INK);
    px(g, 24, 22, INK); px(g, 25, 21, INK); px(g, 26, 22, INK);
  } else if (blink) {
    rectFill(g, 13, 22, 17, 22, INK);
    rectFill(g, 23, 22, 27, 22, INK);
  } else if (pose === "loading") {
    // 긴장한 채 위쪽을 살짝 올려다보는 눈(결과를 기다리는 느낌)
    ellipse(g, 15, 20.6, 1.8, 1.8, INK);
    ellipse(g, 25, 20.6, 1.8, 1.8, INK);
    px(g, 14.5, 19.8, WHITE);
    px(g, 24.5, 19.8, WHITE);
  } else {
    const r = pose === "typing" ? 2.5 : 2;
    ellipse(g, 15, 22, r, r, INK);
    ellipse(g, 25, 22, r, r, INK);
    px(g, 14, 21, WHITE);
    px(g, 24, 21, WHITE);
  }

  // 눈썹
  if (posture === "alert") {
    rectFill(g, 14, 19, 16, 19, INK);
    rectFill(g, 24, 19, 26, 19, INK);
  } else if (posture === "scared") {
    px(g, 13, 20, INK); px(g, 14, 19, INK); px(g, 16, 18, INK);
    px(g, 27, 20, INK); px(g, 26, 19, INK); px(g, 24, 18, INK);
  }

  // 볼터치
  if (posture !== "scared") {
    const cheekR = posture === "happy" ? 2.4 : 2;
    ellipse(g, 12, 27, cheekR, cheekR, CORAL);
    ellipse(g, 28, 27, cheekR, cheekR, CORAL);
  }

  // 코 + 입
  px(g, 20, 25, INK);
  if (pose === "confused") {
    // 당황 = 작고 동그란 "어?" 입(웃음도 찡그림도 아닌 얼떨떨한 표정)
    ellipse(g, 20, 27.5, 1, 1, INK);
  } else if (pose === "loading") {
    // 결과를 기다리며 긴장한 일자 입
    rectFill(g, 19, 27, 21, 27, INK);
  } else if (posture === "happy") {
    px(g, 18, 27, INK); px(g, 19, 28, INK); px(g, 20, 28, INK); px(g, 21, 28, INK); px(g, 22, 27, INK);
  } else if (posture === "calm") {
    px(g, 19, 27, INK); px(g, 20, 28, INK); px(g, 21, 27, INK);
  } else if (posture === "alert") {
    rectFill(g, 19, 27, 21, 27, INK);
  } else {
    rectFill(g, 19, 27, 21, 28, INK);
    ellipse(g, 29, 17, 2, 2, INK);
    ellipse(g, 29, 17, 1, 1, DROP);
  }

  drawBadge(g, cfg.badge, cfg.badgeColor);

  // 비밀번호 입력 중 눈 가리기 — 다른 모든 요소 위에 마지막으로 덮는다.
  if (pose === "eyesCovered") drawPaws(g, "full");
  else if (pose === "peek") drawPaws(g, "peek");

  return g;
}

function renderTo(canvas: HTMLCanvasElement, variant: MascotVariant, blink: boolean, pose: MascotPose) {
  const ctx = canvas.getContext("2d");
  if (!ctx) return;
  const g = buildGrid(variant, blink, pose);
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  for (let y = 0; y < GRID_H; y++) {
    for (let x = 0; x < GRID_W; x++) {
      const c = g[y][x];
      if (c) {
        ctx.fillStyle = c;
        ctx.fillRect(x * RENDER_SCALE, y * RENDER_SCALE, RENDER_SCALE, RENDER_SCALE);
      }
    }
  }
}

export function SafeHomeMascot({
  variant = "default",
  size = "medium",
  animate = true,
  motion,
  intensity = "normal",
  celebrate = false,
  pose = "normal",
  className,
}: {
  variant?: MascotVariant;
  size?: MascotSize;
  animate?: boolean;
  /** 생략하면 variant별 기본 모션을 쓴다(아래 DEFAULT_MOTION). celebrate가 true면 항상 우선한다. */
  motion?: MascotMotion;
  /** danger에서만 의미 있음 — critical이면 더 빠르고 크게 흔들린다(위험 vs 매우 위험 구분). */
  intensity?: MascotIntensity;
  /** true면 마운트 시 1회성 색종이+통통 튀는 애니메이션을 재생한다(조치 완료/재검사 개선 등 축하 순간용). */
  celebrate?: boolean;
  /** 로그인 등에서 쓰는 순간적인 표정 오버라이드(비밀번호 가리기/타이핑 중/당황 등). */
  pose?: MascotPose;
  className?: string;
}) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const resolvedMotion: MascotMotion = motion ?? DEFAULT_MOTION[variant];

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    renderTo(canvas, variant, false, pose);

    const reduceMotion =
      typeof window !== "undefined" &&
      window.matchMedia &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    // 눈을 가리고 있거나(pose) scared 자세면 원본처럼 깜빡이지 않는다.
    if (!animate || reduceMotion || VARIANT_CONFIG[variant].posture === "scared" || pose === "eyesCovered" || pose === "peek") {
      return;
    }

    const interval = setInterval(() => {
      if (!canvasRef.current) return;
      renderTo(canvasRef.current, variant, true, pose);
      setTimeout(() => {
        if (canvasRef.current) renderTo(canvasRef.current, variant, false, pose);
      }, 140);
    }, 4200);
    return () => clearInterval(interval);
  }, [variant, animate, pose]);

  const showPulse = variant === "scanning" && animate && pose === "normal";
  const showScanGlass = variant === "scanning" && animate && pose === "normal";
  const showCelebrate = celebrate && animate;
  // celebrate 중에는 통통 튀는 jump 모션이 variant 기본 모션을 대신한다.
  const motionClass = !animate ? "" : showCelebrate ? " motion-jump" : resolvedMotion !== "none" ? " motion-" + resolvedMotion : "";
  const intensityClass = resolvedMotion === "shake" && intensity === "critical" ? " intensity-critical" : "";
  const poseClass = pose !== "normal" ? " pose-" + pose : "";

  return (
    <span
      className={
        "mascot size-" +
        size +
        (animate ? " animate" : "") +
        motionClass +
        intensityClass +
        poseClass +
        (className ? " " + className : "")
      }
      role="img"
      aria-label="SafeHome 마스코트 홈뭉치"
    >
      <canvas ref={canvasRef} width={GRID_W * RENDER_SCALE} height={GRID_H * RENDER_SCALE} />
      {showPulse && (
        <span className="mascot-pulse" aria-hidden="true">
          <span className="mascot-pulse-ring" />
          <span className="mascot-pulse-ring d2" />
        </span>
      )}
      {showScanGlass && (
        <span className="mascot-scan-glass" aria-hidden="true">
          <Search />
        </span>
      )}
      {showCelebrate && (
        <span className="mascot-confetti" aria-hidden="true">
          {CONFETTI_DOTS.map((d, i) => (
            <i key={i} style={{ "--dx": d.dx, "--dy": d.dy, "--delay": d.delay, background: d.color } as CSSProperties} />
          ))}
        </span>
      )}
    </span>
  );
}
