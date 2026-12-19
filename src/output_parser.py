"""Claude Code fork 응답에서 JSON을 추출하고 Pydantic 모델로 검증합니다."""

from __future__ import annotations

import json
import re
from typing import Any

from pydantic import BaseModel, ValidationError

_CODE_BLOCK_RE = re.compile(r"```(?:json)?\s*\n(.*?)\n```", re.DOTALL)


def extract_json(text: str) -> dict[str, Any]:
    """응답 텍스트에서 JSON 객체를 추출합니다."""
    match = _CODE_BLOCK_RE.search(text)
    if match:
        text = match.group(1)

    start = text.find("{")
    end = text.rfind("}") + 1
    if start == -1 or end == 0:
        start = text.find("[")
        end = text.rfind("]") + 1
    if start == -1 or end == 0:
        raise ValueError(f"No JSON found in response: {text[:300]}")
    return json.loads(text[start:end])


def validate_output(data: dict[str, Any], model_cls: type[BaseModel]) -> BaseModel:
    """파싱된 JSON을 Pydantic 모델로 검증합니다."""
    return model_cls.model_validate(data)


def parse_and_validate(text: str, model_cls: type[BaseModel]) -> BaseModel:
    """파싱 + 검증을 한번에 수행합니다.

    Raises
    ------
    ValueError
        JSON 추출 또는 Pydantic 검증 실패 시
    """
    data = extract_json(text)
    try:
        return model_cls.model_validate(data)
    except ValidationError as exc:
        raise ValueError(
            f"Pydantic validation failed for {model_cls.__name__}: {exc}"
        ) from exc
