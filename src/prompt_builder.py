"""에이전트별 프롬프트를 구성합니다.

Claude Code Agent/Fork 호출에 전달할 완성된 프롬프트를 생성합니다.
DSPy Signature 패턴을 프롬프트 템플릿으로 변환한 구조입니다.
"""

from __future__ import annotations

import json
from typing import Any

from pydantic import BaseModel

from .models.enums import AgentRole
from .term_indirection import soften


def schema_for(model_cls: type[BaseModel]) -> dict[str, Any]:
    """Pydantic 모델의 JSON 스키마를 반환합니다."""
    return model_cls.model_json_schema()


def build_prompt(
    system_prompt: str,
    input_data: dict[str, Any],
    output_model: type[BaseModel],
    *,
    soften_terms: bool = True,
    extra_instructions: str = "",
) -> str:
    """fork에 전달할 완성된 프롬프트를 생성합니다.

    Parameters
    ----------
    system_prompt:
        에이전트의 역할과 원칙을 정의하는 시스템 프롬프트.
    input_data:
        에이전트에게 전달할 입력 데이터 (JSON 직렬화 가능).
    output_model:
        기대하는 출력의 Pydantic 모델 클래스.
    soften_terms:
        True이면 용어 간접화를 적용합니다 (Fable 대응).
    extra_instructions:
        추가 지시사항 (형식 가이드, 개선 지침 등).
    """
    prompt = system_prompt
    if soften_terms:
        prompt = soften(prompt)

    output_schema = json.dumps(
        schema_for(output_model), ensure_ascii=False, indent=2
    )
    input_json = json.dumps(input_data, ensure_ascii=False, indent=2, default=str)

    parts = [
        f"## Role\n{prompt}",
        f"## Input\n```json\n{input_json}\n```",
        f"## Expected Output Schema\n```json\n{output_schema}\n```",
    ]

    if extra_instructions:
        parts.append(f"## Additional Instructions\n{extra_instructions}")

    parts.append(
        "## Output Rules\n"
        "- 위 스키마에 정확히 맞는 단일 JSON 객체로만 응답하세요.\n"
        "- JSON 외 다른 텍스트는 포함하지 마세요.\n"
        "- 모든 필드를 채우세요. 값이 없으면 기본값(빈 문자열, 빈 배열, 0)을 사용하세요."
    )

    return "\n\n".join(parts)
