# Phase 3: Core Rewrite — Anthropic API → Prompt-as-Code

**Date**: 2026-12-19  
**Status**: Completed  
**Commit**: `2940720`

## Objective

구독형(claude.ai) 전용 아키텍처로 전환. Anthropic API 직접 호출을 모두 제거하고 Claude Code Agent/Fork 메커니즘 기반 Prompt-as-Code 패턴으로 재작성.

## Changes

### Core 모듈 (3개)

| File | 변경 내용 |
|------|-----------|
| `src/agents/base.py` | `prepare()`/`parse()` 패턴, `_output_model()` 추상 메서드. `_call_llm()`, `_run_agentic_loop()`, `process()` 제거 |
| `src/harness.py` | `prepare_*/parse_*` 파사드 메서드. API client 제거 |
| `src/feedback/loop.py` | `prepare_initial/validate/refine` 패턴. async `run()` 제거 |

### 에이전트 (6개)

| Agent | 제거된 메서드 |
|-------|-------------|
| ThreatAnalyst | `process()`, `_analyze_sample()`, `_validate_rule()` |
| Reverser | `process()`, `_analyze_binary()`, `_clarify()`, `_run_and_parse()` |
| WebSecurity | `process()` |
| PolicyExpert | `process()`, `_generate_rule()`, `_refine_rule()`, `_repair_syntax()`, `_ask()`, `generate_sigma/eql/yara()` |
| SecurityDev | `process()`, `_analyze()` |
| Orchestrator | `process()`, `run_pipeline()`, `_run_behavior/binary/web()`, `_dispatch()`, `_write_summary()` |

### 테스트

| File | 변경 내용 |
|------|-----------|
| `tests/test_integration.py` | 새 `__init__` 시그니처 대응, `TestPrepareAndParse` 6개 테스트 추가, async 제거 |

## Metrics

- **10 files changed**: -1,464 / +611 lines
- **71 tests passed, 0 failures**
- **API 의존성**: 완전 제거 (anthropic 패키지 import 없음)

## Architecture (Before → After)

```
Before: Agent.process(input) → _run_agentic_loop() → Anthropic API → parsed result
After:  Agent.prepare(input) → PreparedPrompt → [Fork 실행] → Agent.parse(text) → Pydantic model
```

## Next Steps

- [ ] E2E integration test (Orchestrator-led pipeline with fork)
- [ ] Docs/00_SSoT 갱신
- [ ] README.md 아키텍처 다이어그램 업데이트
