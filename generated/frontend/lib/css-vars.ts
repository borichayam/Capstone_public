import type { CSSProperties } from "react";

/**
 * 인라인 style에 CSS custom property(`--dial` 등)를 넣기 위한 타입 헬퍼.
 * React.CSSProperties는 커스텀 프로퍼티를 모델링하지 않으므로, 값을
 * `any`로 우회하는 대신 실제 값 타입(string)으로 좁혀서 쓴다.
 */
export type CSSVarStyle = CSSProperties & Record<`--${string}`, string>;
