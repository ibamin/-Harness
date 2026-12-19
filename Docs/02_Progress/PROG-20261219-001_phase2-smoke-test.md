# Phase 2: PolicyExpert Smoke Test 결과

**Date**: 2026-12-19
**Status**: PASS (9/9)

## Test Configuration

| 항목 | 값 |
|------|-----|
| Agent | PolicyExpert |
| Model | Fable 5.2 (fork) |
| Input | Mock BehaviorReport (T1059.001, T1547.001, T1071.001) |
| Output Format | Sigma |
| Prompt Builder | `src/prompt_builder.py` (soften_terms=True) |
| Validation | `src/output_parser.py` + `src/tool_utils.py` |

## Pipeline Flow

```
Mock BehaviorReport
  → prompt_builder.build_prompt() (2700 chars)
  → Agent/Fork (model=fable, ~17s)
  → output_parser.parse_and_validate()
  → DetectionRule (Pydantic)
  → validate_syntax (Sigma YAML)
```

## Results

| Check | Result |
|-------|--------|
| Pydantic validation | PASS |
| Sigma syntax (tool_utils) | PASS |
| Sigma YAML parse | PASS |
| ATT&CK coverage 100% | PASS (3/3 techniques mapped) |
| Has FP filters | PASS (filter_legitimate_parents, filter_system_accounts) |
| Has falsepositives section | PASS (3 entries) |
| Confidence > 0.7 | PASS (0.85) |
| FP rate < 0.05 | PASS (0.04) |
| Has companion rule suggestions | PASS (2 companion rules) |

## Generated Rule Quality

- **Title**: Suspicious Executable Spawning Hidden Encoded PowerShell with Persistence
- **Level**: high
- **Detection**: selection_powershell + NOT filter_legitimate_parents + NOT filter_system_accounts
- **Selection criteria**: Image endswith powershell.exe, CommandLine contains -WindowStyle Hidden -EncodedCommand
- **FP filter**: Legitimate parent processes (svchost, services, msiexec, dism, TiWorker, gpscript, ccmexec, wsmprovhost)
- **System account filter**: SYSTEM, LOCAL SERVICE, NETWORK SERVICE

## Key Findings

1. **Fable 5.2는 PolicyExpert 역할에서 안전하게 동작**: safety classifier 거부 없음
2. **용어 간접화(term indirection) 불필요**: PolicyExpert 도메인(Detection Engineering)은 Fable에서 순수하게 처리됨
3. **JSON 출력 품질 우수**: 첫 시도에서 유효한 JSON, Pydantic 검증 통과
4. **Sigma 룰 실무 적용 가능 수준**: YAML 구조, detection 블록, FP 필터, ATT&CK 태그 완비
5. **추가 가치**: companion rule 제안 (registry_set, network_connection 별도 룰)

## Next Steps

- [ ] ThreatAnalyst smoke test (Fable)
- [ ] Reverser smoke test (Opus fallback 필요 여부 확인)
- [ ] PolicyExpert → ThreatAnalyst feedback loop chain test
- [ ] EQL/YARA 형식 테스트
