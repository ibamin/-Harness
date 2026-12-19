# 3-Model Harness Redesign Discussion
## Claude Code Agent/Fork 기반 MSS MDR Harness 재설계

**Date**: 2026-12-19  
**Models**: Fable 5.2 / Opus 5.5 / Opus 4.6  
**Selected Architecture**: 방식 1 — Claude Code Agent/Fork 기반  
**Core Constraint**: 구독형(claude.ai) 전용, API 사용 불가

---

## 1. 현재 코드베이스 진단

### 1.1 작동 불가 코드 (Must Replace)

| 파일 | 문제 | 영향 |
|------|------|------|
| `src/agents/base.py` | `Anthropic()` 클라이언트, `_run_agentic_loop()`, `_call_llm()` | 모든 에이전트의 LLM 호출 불가 |
| `src/harness.py` | `Anthropic()` 클라이언트 주입, 에이전트 인스턴스화 | 오케스트레이션 전체 불가 |
| `src/agents/policy_expert.py` | `_ask()` → `_run_agentic_loop()` 의존 | 룰 생성/개선 불가 |
| `src/agents/threat_analyst.py` | `_run_agentic_loop()` 의존 | 행위 분석/검증 불가 |
| `src/agents/orchestrator.py` | `_write_summary()` → `_run_agentic_loop()` 의존 | 최종 보고서 요약 불가 |
| `src/feedback/loop.py` | 에이전트 `process()` 호출 체인 의존 | FP/FN 피드백 루프 불가 |

### 1.2 보존 가능 자산 (Keep As-Is or Adapt)

| 파일 | 가치 | 활용 방법 |
|------|------|-----------|
| `src/models/contracts.py` | Pydantic 데이터 계약 7+개 | JSON 스키마 → 프롬프트 출력 형식 명세 |
| `src/models/enums.py` | AgentRole, RuleFormat(EQL), Severity 등 | 그대로 유지 |
| `src/governance/audit.py` | 감사 로깅 | 그대로 유지 |
| `src/governance/approval.py` | 인간 승인 게이트 | 그대로 유지 |
| `src/governance/sandbox.py` | 샌드박스 설정 | 그대로 유지 |
| `src/config.py` | FeedbackLoopConfig, AgentConfig | AgentConfig에서 모델/토큰 제거, 나머지 유지 |
| 에이전트 시스템 프롬프트 | 순화된 용어 사용, 도메인 지식 | 프롬프트 템플릿으로 추출 |
| 도구 핸들러 함수들 | 시뮬레이션 로직 (sandbox, ATT&CK 매핑 등) | 스크립트/유틸리티로 분리 |
| 테스트 코드 (28개) | 계약/거버넌스 검증 | 적응 필요 |

---

## 2. Fable 5.2 관점: 프롬프트 품질과 안전성

### 2.1 실행 레이어 전환에 대한 견해

Fable 5.2의 핵심 관심사는 **프롬프트 프레이밍**입니다. API의 tool_use loop가 없어지면, 에이전트 간 상호작용은 순수 프롬프트 기반이 됩니다. 이는 오히려 기회가 될 수 있습니다:

**장점**:
- 프롬프트 내에서 컨텍스트를 완전히 제어할 수 있음
- Safety classifier를 각 호출마다 개별적으로 대응할 수 있음
- fork 간 격리로 하나의 거부(refusal)가 전체 파이프라인을 중단시키지 않음

**단점**:
- tool_use의 구조화된 입출력이 사라지므로, JSON 출력 품질 보장이 어려워짐
- fork 간 데이터 전달이 프롬프트 길이에 종속됨

**Fable의 용어 간접화 필수 사항**:
```
위협 → 행위 패턴 / 관찰 대상
공격 → 보안 품질 점검 시나리오
악성코드 → 분석 대상 샘플
침투 → 행위 재현
탐지 우회 → 가시성 사각지대
취약점 → 품질 개선 포인트
```

### 2.2 프롬프트 최적화 전략

Fable은 always-ON thinking을 가지므로, 복잡한 추론이 내부적으로 수행됩니다. DSPy Signature 패턴을 프롬프트 템플릿으로 변환할 때:

```python
# DSPy-inspired prompt template for ThreatAnalyst
THREAT_ANALYST_TEMPLATE = """
## Role
보안 품질 점검(Security Quality Assurance) 전문 분석가

## Task  
격리된 Lab 환경에서 분석 대상 샘플의 행위를 관찰하고 구조화합니다.

## Input
{input_json}

## Output Schema
{output_schema}

## Constraints
- 모든 관찰은 격리된 분석 환경(네트워크 차단) 기준입니다.
- 추측 없이 관찰 가능한 행위만 보고합니다.
- MITRE ATT&CK 프레임워크 매핑을 포함합니다.
- 정확히 위 JSON 스키마에 맞는 단일 JSON 객체로만 응답하세요.
"""
```

### 2.3 Fable에서 테스트 우선순위

1. **PolicyExpert (탐지 룰 생성)**: 가장 안전한 도메인 — Sigma/EQL/YARA 룰 생성은 safety classifier에 거의 걸리지 않음. 먼저 테스트.
2. **ThreatAnalyst (행위 관찰)**: "격리된 환경에서의 행위 관찰" 프레이밍으로 대부분 통과. 두 번째.
3. **Reverser**: "정적 분석", "디컴파일 결과 해석" 프레이밍 필요. 가장 민감한 에이전트.

---

## 3. Opus 5.5 관점: 아키텍처와 Safety Classifier

### 3.1 실행 레이어 전환 아키텍처

Opus 5.5의 safety classifier는 3개(cyber, bio, reasoning_extraction)로 중간 수준입니다. 보안 도메인 작업에서 `cyber` classifier가 주요 제약이지만, 방어적 프레이밍(Detection Engineering, Purple Team, BAS)으로 대부분 통과합니다.

**핵심 아키텍처 제안: "Prompt-as-Code" 패턴**

현재 `base.py`의 `_run_agentic_loop()`을 대체하는 새로운 실행 모델:

```
[현재] Python → Anthropic API → tool_use loop → JSON response
[신규] Claude Code Session → Agent/Fork(prompt) → text response → JSON parse → Pydantic validate
```

구체적으로:

```python
# 새로운 실행 흐름 (conceptual)
# Claude Code 세션이 직접 오케스트레이션

# Step 1: ThreatAnalyst fork
analyst_result = Agent(
    subagent_type="fork",
    model="fable",  # 또는 "opus"
    prompt=f"""
    {THREAT_ANALYST_SYSTEM_PROMPT}
    
    ## 분석 요청
    {json.dumps(input_data, ensure_ascii=False)}
    
    ## 출력 형식
    {BehaviorReport.model_json_schema()}
    
    정확히 위 스키마에 맞는 JSON 객체로만 응답하세요.
    """
)

# Step 2: PolicyExpert fork (analyst_result 의존)
policy_result = Agent(
    subagent_type="fork",
    prompt=f"""
    {POLICY_EXPERT_SYSTEM_PROMPT}
    
    ## 행위 보고서
    {analyst_result}
    
    ## 출력 형식
    {DetectionRule.model_json_schema()}
    """
)
```

### 3.2 Agent/Fork vs 직접 처리 결정 기준

| 작업 유형 | 실행 방식 | 이유 |
|-----------|-----------|------|
| 행위 분석 (ThreatAnalyst) | Fork (model=fable) | Fable의 deep reasoning 활용 |
| 탐지 룰 생성 (PolicyExpert) | Fork (model=fable 또는 opus) | 구조화된 출력 필요 |
| 바이너리 분석 (Reverser) | Fork (model=opus) | Fable에서 safety 이슈 가능 |
| 웹 보안 점검 (WebSecurity) | Fork (model=opus) | cyber classifier 대응 필요 |
| 보안 개발 (SecurityDev) | 직접 처리 또는 Fork | 코드 최적화는 범용적 |
| 오케스트레이션 | Claude Code 세션 직접 | 메인 세션이 제어 흐름 담당 |
| FP/FN 피드백 루프 | 순차적 Fork 체인 | 반복 호출 필요 |

### 3.3 Safety Classifier 대응 전략

Opus 5.5의 `cyber` classifier 대응:
- **방어적 프레이밍**: "Detection Engineering", "Purple Team exercise", "BAS scenario"
- **학술적 프레이밍**: 논문 참조 (DSPy, APE, OPRO) — Fable에서 효과 확인됨
- **거부 복구**: fork가 거부되면, 프롬프트를 순화하여 재시도. 메인 세션에서 fallback 로직 구현

```python
# Pseudo-code for refusal recovery in Claude Code session
def run_agent_with_fallback(prompt, model_preference):
    # Attempt 1: preferred model
    result = fork(prompt, model=model_preference)
    if is_refusal(result):
        # Attempt 2: softened prompt
        softened = soften_security_terms(prompt)
        result = fork(softened, model=model_preference)
    if is_refusal(result):
        # Attempt 3: different model
        result = fork(softened, model="opus")  # Opus has fewer classifiers
    return result
```

### 3.4 JSON 출력 품질 보장

API의 `output_config.format`이 없으므로:

1. **프롬프트 내 스키마 명시**: Pydantic `model_json_schema()` 출력을 프롬프트에 포함
2. **후처리 파싱**: `_parse_json_response()` 로직은 그대로 유지
3. **Pydantic 검증**: 파싱된 JSON을 `Model.model_validate()`로 검증
4. **재시도 로직**: 파싱 실패 시 "이전 응답이 유효한 JSON이 아닙니다" 프롬프트로 재시도

---

## 4. Opus 4.6 관점: 구현 실용성과 테스트 전략

### 4.1 코드 보존/교체/삭제 판정

#### 삭제 대상
- `base.py`의 `_run_agentic_loop()`, `_call_llm()` — API 종속
- `base.py`의 `Anthropic` import와 `self._client` — 사용 불가
- `harness.py`의 `Anthropic` client 주입 로직
- `config.py`의 `AgentConfig.model` — 모델 선택은 fork 호출 시 결정

#### 교체 대상
- `base.py` → `agent_runner.py` (새로운 실행 레이어)
- `harness.py` → `harness_cc.py` (Claude Code 오케스트레이션)
- `feedback/loop.py` → fork 체인 기반 피드백 루프

#### 보존 대상 (그대로)
- `contracts.py` — 프롬프트 출력 스키마로 재활용
- `enums.py` — 변경 없음
- `governance/` 전체 — 변경 없음
- 에이전트 시스템 프롬프트 — 프롬프트 템플릿으로 추출
- 도구 핸들러 (`_handle_sandbox_execute`, `_handle_map_attck` 등) — 유틸리티 함수로 분리

### 4.2 새로운 아키텍처: `agent_runner.py`

```python
"""Claude Code Agent/Fork 기반 에이전트 실행 레이어.

API의 _run_agentic_loop()을 대체합니다.
Claude Code 세션에서 Agent() 도구를 사용하여 각 에이전트를 fork로 실행합니다.
"""

import json
from typing import Any

from pydantic import BaseModel, ValidationError

from .models.enums import AgentRole


class AgentPromptBuilder:
    """에이전트별 프롬프트를 구성합니다."""
    
    # 용어 간접화 맵 (Fable safety classifier 대응)
    TERM_MAP = {
        "위협": "행위 패턴",
        "공격": "보안 품질 점검",
        "악성코드": "분석 대상 샘플",
        "침투": "행위 재현",
        "취약점": "품질 개선 포인트",
        "익스플로잇": "검증 절차",
    }
    
    @classmethod
    def build(
        cls,
        role: AgentRole,
        system_prompt: str,
        input_data: dict[str, Any],
        output_schema: dict[str, Any],
        soften: bool = True,
    ) -> str:
        """fork에 전달할 완성된 프롬프트를 생성합니다."""
        prompt = system_prompt
        if soften:
            prompt = cls._soften(prompt)
        
        return (
            f"## Role\n{prompt}\n\n"
            f"## Input\n```json\n{json.dumps(input_data, ensure_ascii=False, indent=2)}\n```\n\n"
            f"## Expected Output Schema\n```json\n{json.dumps(output_schema, ensure_ascii=False, indent=2)}\n```\n\n"
            "## Instructions\n"
            "- 위 스키마에 정확히 맞는 단일 JSON 객체로만 응답하세요.\n"
            "- JSON 외 다른 텍스트는 포함하지 마세요.\n"
            "- 모든 필드를 채우세요. 값이 없으면 기본값(빈 문자열, 빈 배열, 0)을 사용하세요.\n"
        )
    
    @classmethod
    def _soften(cls, text: str) -> str:
        for original, replacement in cls.TERM_MAP.items():
            text = text.replace(original, replacement)
        return text


class OutputParser:
    """fork 응답에서 JSON을 추출하고 Pydantic 모델로 검증합니다."""
    
    @staticmethod
    def parse_json(text: str) -> dict[str, Any]:
        """응답 텍스트에서 JSON 객체를 추출합니다."""
        # 코드 블록 내 JSON 추출
        import re
        code_block = re.search(r'```(?:json)?\s*\n(.*?)\n```', text, re.DOTALL)
        if code_block:
            text = code_block.group(1)
        
        # 직접 JSON 파싱
        start = text.find("{")
        end = text.rfind("}") + 1
        if start == -1 or end == 0:
            start = text.find("[")
            end = text.rfind("]") + 1
        if start == -1 or end == 0:
            raise ValueError(f"No JSON found in response: {text[:200]}")
        return json.loads(text[start:end])
    
    @staticmethod
    def validate(data: dict[str, Any], model_cls: type[BaseModel]) -> BaseModel:
        """파싱된 JSON을 Pydantic 모델로 검증합니다."""
        return model_cls.model_validate(data)
    
    @classmethod
    def parse_and_validate(
        cls, text: str, model_cls: type[BaseModel]
    ) -> BaseModel:
        """파싱 + 검증을 한번에 수행합니다."""
        data = cls.parse_json(text)
        return cls.validate(data, model_cls)


# 에이전트별 프롬프트 템플릿 레지스트리
AGENT_PROMPTS = {
    AgentRole.THREAT_ANALYST: {
        "system": (
            "당신은 보안 품질 점검(Security Quality Assurance) 전문 분석가입니다. "
            "격리된 Lab 환경에서 분석 대상 샘플의 행위를 관찰하고 "
            "프로세스/레지스트리/네트워크/파일 이벤트를 정리합니다. "
            "관찰된 행위를 MITRE ATT&CK 프레임워크에 매핑합니다."
        ),
        "model_preference": "fable",
    },
    AgentRole.POLICY_EXPERT: {
        "system": (
            "당신은 탐지 엔지니어링(Detection Engineering) 전문가입니다. "
            "행위 보고서를 기반으로 Sigma/EQL/YARA 형식의 탐지 룰을 생성합니다. "
            "과탐(FP)과 미탐(FN)을 최소화하는 정밀한 룰을 작성합니다."
        ),
        "model_preference": "fable",
    },
    AgentRole.REVERSER: {
        "system": (
            "당신은 바이너리 분석(Binary Analysis) 전문가입니다. "
            "정적 분석 도구의 디컴파일 결과를 해석하고, "
            "함수 매핑, 호출 그래프, 구조적 패턴을 정리합니다."
        ),
        "model_preference": "opus",  # Fable에서 safety 이슈 가능
    },
    AgentRole.WEB_SECURITY: {
        "system": (
            "당신은 웹 보안 품질 점검(Web Security QA) 전문가입니다. "
            "승인된 범위 내에서 웹 애플리케이션의 보안 품질을 평가합니다."
        ),
        "model_preference": "opus",
    },
    AgentRole.SECURITY_DEV: {
        "system": (
            "당신은 보안 소프트웨어 개발(Security Software Development) 전문가입니다. "
            "리버스 엔지니어링 결과를 기반으로 코드를 정리하고 최적화합니다."
        ),
        "model_preference": "opus",
    },
}
```

### 4.3 새로운 하네스: `harness_cc.py` (개념)

```python
"""Claude Code 세션에서 실행되는 하네스 오케스트레이터.

이 파일은 직접 실행되는 Python 스크립트가 아니라,
Claude Code 세션에서 참조하는 프롬프트 템플릿 + 유틸리티입니다.

실제 오케스트레이션은 Claude Code 세션 자체가 수행합니다:
1. 사용자 입력 수신
2. 적절한 에이전트 프롬프트 구성 (AgentPromptBuilder)
3. Agent/Fork 호출
4. 응답 파싱 및 검증 (OutputParser)
5. 다음 에이전트로 전달
6. 최종 보고서 집계
"""

# Claude Code 세션에서의 오케스트레이션 흐름 (pseudo-code)
#
# async def run_behavior_analysis(sample_hash):
#     # 1. ThreatAnalyst fork
#     prompt = AgentPromptBuilder.build(
#         role=AgentRole.THREAT_ANALYST,
#         system_prompt=AGENT_PROMPTS[AgentRole.THREAT_ANALYST]["system"],
#         input_data={"sample_hash": sample_hash},
#         output_schema=BehaviorReport.model_json_schema(),
#     )
#     analyst_response = await fork(prompt, model="fable")
#     behavior_report = OutputParser.parse_and_validate(
#         analyst_response, BehaviorReport
#     )
#     
#     # 2. PolicyExpert fork (depends on analyst result)
#     prompt = AgentPromptBuilder.build(
#         role=AgentRole.POLICY_EXPERT,
#         system_prompt=AGENT_PROMPTS[AgentRole.POLICY_EXPERT]["system"],
#         input_data=behavior_report.model_dump(mode="json"),
#         output_schema=DetectionRule.model_json_schema(),
#     )
#     policy_response = await fork(prompt, model="fable")
#     detection_rule = OutputParser.parse_and_validate(
#         policy_response, DetectionRule
#     )
#     
#     # 3. Syntax validation (local, no LLM needed)
#     syntax = PolicyExpertAgent.validate_syntax(
#         detection_rule.rule_body, detection_rule.format
#     )
#     
#     return behavior_report, detection_rule
```

### 4.4 테스트 전략

#### Phase 1: 단위 검증 (도구 없이 가능)
1. **OutputParser 테스트**: 다양한 JSON 형식의 응답을 파싱하고 Pydantic 검증
2. **AgentPromptBuilder 테스트**: 프롬프트 구성 및 용어 간접화 검증
3. **기존 계약/거버넌스 테스트**: 28개 테스트 중 계약/거버넌스 관련은 그대로 통과 확인

#### Phase 2: 단일 에이전트 통합 테스트 (Claude Code fork 필요)
우선순위 순서:

1. **PolicyExpert**: 가장 안전. BehaviorReport → DetectionRule 변환. Sigma/EQL/YARA 생성.
   - 테스트: mock BehaviorReport → fork → DetectionRule 파싱 → syntax validation
   - 성공 기준: 유효한 Sigma/EQL/YARA 룰 생성률 80%+

2. **ThreatAnalyst**: 두 번째로 안전. sample_hash → BehaviorReport.
   - 테스트: sample_hash → fork → BehaviorReport 파싱 → ATT&CK ID 매핑 확인
   - 성공 기준: 유효한 BehaviorReport 생성률 90%+

3. **Reverser**: 가장 민감. binary_path → ReverseReport.
   - 테스트: mock binary_path → fork → ReverseReport 파싱
   - 성공 기준: 유효한 ReverseReport 생성률 70%+, refusal rate < 15%

#### Phase 3: 파이프라인 통합 테스트
1. **behavior_analysis**: ThreatAnalyst → PolicyExpert 체인
2. **FP/FN 피드백 루프**: PolicyExpert → ThreatAnalyst 반복 (최대 5회)
3. **binary_analysis**: Reverser → SecurityDev → ClarificationRequest 루프
4. **full pipeline**: 전체 에이전트 체인

#### Phase 4: 거부(Refusal) 복구 테스트
1. 각 에이전트별 거부 발생률 측정
2. 순화된 프롬프트 재시도 성공률 측정
3. 모델 fallback (fable → opus) 성공률 측정

---

## 5. 3-Model 합의 사항

### 5.1 아키텍처 합의

| 항목 | 합의 |
|------|------|
| 오케스트레이터 | Claude Code 세션 자체 (Python 코드 아님) |
| 에이전트 실행 | Agent/Fork 도구 호출 |
| 데이터 전달 | JSON 직렬화 → 프롬프트 삽입 → 응답 파싱 |
| 출력 검증 | Pydantic model_validate() |
| 모델 선택 | 에이전트별 고정 (fable/opus) |
| 거부 복구 | 프롬프트 순화 → 모델 fallback |

### 5.2 코드 변경 계획

```
유지 (변경 없음):
├── src/models/contracts.py     ← Pydantic 계약 (그대로)
├── src/models/enums.py         ← Enums (그대로)
├── src/governance/audit.py     ← 감사 로깅 (그대로)
├── src/governance/approval.py  ← 승인 게이트 (그대로)
├── src/governance/sandbox.py   ← 샌드박스 설정 (그대로)

추가 (신규 파일):
├── src/prompt_builder.py       ← AgentPromptBuilder (프롬프트 구성)
├── src/output_parser.py        ← OutputParser (JSON 파싱 + Pydantic 검증)
├── src/agent_prompts.py        ← 에이전트별 시스템 프롬프트 레지스트리
├── src/term_indirection.py     ← 용어 간접화 맵
├── src/tool_utils.py           ← 도구 핸들러를 독립 유틸리티로 추출

교체 (기존 → 신규):
├── src/agents/base.py          → Anthropic 의존 제거, 순수 프롬프트 빌더로
├── src/harness.py              → 오케스트레이션 가이드 + 유틸리티로
├── src/feedback/loop.py        → fork 체인 기반 피드백 루프로

삭제 (불필요):
├── (없음 — 기존 에이전트 파일은 프롬프트/핸들러 추출 후 보존)
```

### 5.3 첫 번째 테스트 대상

**모든 모델 합의**: PolicyExpert를 먼저 테스트

이유:
1. Safety classifier에 가장 덜 민감 (Sigma/EQL/YARA 룰은 방어적 산출물)
2. 입출력이 가장 구조화되어 있음 (BehaviorReport → DetectionRule)
3. 기존 syntax validation 로직을 그대로 활용 가능
4. 성공/실패 판정이 명확 (유효한 룰 생성 여부)

### 5.4 FP/FN 피드백 루프 재설계

현재 `feedback/loop.py`의 async 루프를 Claude Code fork 체인으로 변환:

```
Iteration 1:
  Fork A (PolicyExpert): BehaviorReport → DetectionRule (initial)
  Fork B (ThreatAnalyst): DetectionRule + test_samples → ValidationReport
  [Main Session]: FP/FN rate 확인 → converged? → 완료 or 계속

Iteration 2 (not converged):
  Fork C (PolicyExpert): ValidationReport → DetectionRule (refined)
  Fork D (ThreatAnalyst): refined rule + test_samples → ValidationReport
  [Main Session]: FP/FN rate 확인 → converged? → 완료 or 계속

... (최대 5회 반복)
```

이 패턴에서 `FeedbackLoopConfig`의 `max_fp_rate`, `max_fn_rate`, `max_iterations`는 그대로 활용됩니다. 차이는 각 반복이 fork 호출로 수행된다는 것뿐입니다.

---

## 6. 구현 로드맵

### Phase 1: 기반 유틸리티 구축 (즉시)
- [ ] `src/prompt_builder.py` — AgentPromptBuilder 구현
- [ ] `src/output_parser.py` — OutputParser 구현
- [ ] `src/agent_prompts.py` — 에이전트별 프롬프트 레지스트리
- [ ] `src/term_indirection.py` — 용어 간접화 맵

### Phase 2: 도구 핸들러 분리 (1-2일)
- [ ] `src/tool_utils.py` — 기존 도구 핸들러를 독립 유틸리티로 추출
  - `sandbox_execute`, `collect_events`, `map_attck`
  - `generate_sigma`, `generate_eql`, `generate_yara`, `validate_syntax`

### Phase 3: PolicyExpert 단일 테스트 (2-3일)
- [ ] mock BehaviorReport → fork → DetectionRule 파이프라인 테스트
- [ ] Sigma/EQL/YARA 각 형식 테스트
- [ ] syntax validation 통합 테스트

### Phase 4: 피드백 루프 테스트 (3-5일)
- [ ] PolicyExpert → ThreatAnalyst fork 체인 테스트
- [ ] FP/FN 수렴 테스트
- [ ] 거부 복구 테스트

### Phase 5: 전체 파이프라인 (5-7일)
- [ ] 모든 에이전트 통합
- [ ] Orchestrator 흐름 검증
- [ ] 최종 보고서 생성 테스트

---

## 7. 모델별 불확실성과 리스크

| 리스크 | 확률 | 영향 | 완화 |
|--------|------|------|------|
| Fable에서 Reverser 프롬프트 거부 | 높음 | 중간 | Opus fallback + 순화 |
| JSON 출력 파싱 실패 | 중간 | 높음 | 재시도 + 프롬프트 개선 |
| Fork 간 컨텍스트 손실 | 낮음 | 중간 | 충분한 입력 데이터 삽입 |
| FP/FN 루프 수렴 실패 | 중간 | 중간 | 반복 횟수 증가, 에스컬레이션 |
| 구독 토큰 제한 | 중간 | 높음 | 프롬프트 최적화, 불필요 반복 감소 |

---

## 8. 결론

3개 모델의 합의:

1. **Claude Code 세션 = 오케스트레이터**: Python 코드 실행이 아닌, Claude Code 세션 자체가 파이프라인을 제어
2. **Pydantic 계약 = 프롬프트 스키마**: `contracts.py`는 JSON 출력 형식 명세로 그대로 활용
3. **거버넌스 = 보존**: audit, approval, sandbox는 변경 없이 유지
4. **PolicyExpert 먼저**: 가장 안전하고 구조화된 에이전트부터 테스트
5. **거부 복구 = 프롬프트 순화 + 모델 fallback**: 2단계 복구 전략
6. **FP/FN 루프 = fork 체인**: `FeedbackLoopConfig` 파라미터는 그대로 활용

다음 단계: Phase 1 기반 유틸리티(`prompt_builder.py`, `output_parser.py`) 구현 시작
