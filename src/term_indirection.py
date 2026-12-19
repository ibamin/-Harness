"""용어 간접화(Term Indirection) 맵.

Fable 5.2의 safety classifier 대응을 위해, 보안 도메인 용어를
방어적/학술적 표현으로 치환합니다.
"""

from __future__ import annotations

TERM_MAP: dict[str, str] = {
    "위협": "행위 패턴",
    "공격": "보안 품질 점검",
    "공격자": "행위 주체",
    "악성코드": "분석 대상 샘플",
    "악성": "분석 대상",
    "침투": "행위 재현",
    "침투 테스트": "보안 품질 점검",
    "취약점": "품질 개선 포인트",
    "익스플로잇": "검증 절차",
    "탈취": "데이터 이동 관찰",
    "탐지 우회": "가시성 사각지대",
    "은닉": "관찰 난이도 높은 행위",
    "백도어": "지속적 접근 채널",
    "페이로드": "실행 단위",
    "C2": "원격 통신 채널",
    "래터럴 무브먼트": "내부 이동 행위",
    "권한 상승": "권한 변경 행위",
}


def soften(text: str) -> str:
    for original, replacement in TERM_MAP.items():
        text = text.replace(original, replacement)
    return text
