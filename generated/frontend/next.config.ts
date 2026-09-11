import type { NextConfig } from "next";

// frontend.md 3번 섹션: 개발 환경 기본값은 http://localhost:8000.
// 값은 NEXT_PUBLIC_API_BASE_URL로만 주입한다(Secret이 아니라 공개 API 베이스
// URL이라 클라이언트 번들에 포함돼도 안전하다). RPI_INTERNAL_TOKEN 등의
// Secret은 이 프로젝트 어디에도 두지 않는다.
const nextConfig: NextConfig = {
  env: {
    NEXT_PUBLIC_API_BASE_URL:
      process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://localhost:8000",
  },
  // 좌측 하단 개발용 N 아이콘이 프로필 클릭 영역과 겹쳐서 끔(빌드/런타임 에러 오버레이는 유지됨).
  devIndicators: false,
};

export default nextConfig;
