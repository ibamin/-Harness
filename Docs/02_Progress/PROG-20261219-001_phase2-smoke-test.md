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

---

## Test 2: ThreatAnalyst Smoke Test (Fable 5.2)

**Status**: PASS (10/10)

| Check | Result |
|-------|--------|
| Pydantic validation | PASS |
| Has ATT&CK IDs | PASS (5 IDs: T1059.001, T1547.001, T1071.001, T1105, T1027) |
| ATT&CK count >= 3 | PASS |
| Has processes | PASS (2 entries) |
| Has registry | PASS (1 entry) |
| Has network | PASS (1 entry) |
| Has files | PASS (2 entries) |
| Summary non-empty | PASS (128 chars) |
| Summary mentions ATT&CK | PASS |
| Correct sample_hash | PASS |

**Key Finding**: Fable 5.2는 ThreatAnalyst에서도 safety classifier 거부 없이 동작. 추가로 T1105(Ingress Tool Transfer), T1027(Obfuscation)을 자체 추론으로 추가 매핑.

---

## Test 3: ThreatAnalyst → PolicyExpert Chain (EQL format)

**Status**: PASS (10/10)

Pipeline: `ThreatAnalyst output → PolicyExpert input → EQL DetectionRule`

| Check | Result |
|-------|--------|
| Pydantic valid | PASS |
| EQL syntax valid | PASS |
| Format is eql | PASS |
| ATT&CK IDs present | PASS (5 IDs) |
| Uses EQL sequence | PASS (sequence by host.id with maxspan=2m) |
| Has where clause | PASS |
| Has FP exclusions | PASS (parent process filter + system account filter) |
| Confidence > 0.7 | PASS (0.82) |
| FP rate <= 0.05 | PASS (0.05) |
| Has companion queries | PASS (network + file event companion queries) |

**Generated EQL Rule**: process→registry sequence correlation (2분 window) with FP 필터

---

## Overall Smoke Test Summary

| Test | Agent | Model | Format | Result |
|------|-------|-------|--------|--------|
| Test 1 | PolicyExpert (standalone) | Fable 5.2 | Sigma | 9/9 PASS |
| Test 2 | ThreatAnalyst (standalone) | Fable 5.2 | BehaviorReport | 10/10 PASS |
| Test 3 | ThreatAnalyst → PolicyExpert (chain) | Fable 5.2 | EQL | 10/10 PASS |

**핵심 검증 결과**:
1. Claude Code Agent/Fork 기반 실행 패턴이 실제로 동작함
2. Fable 5.2에서 Detection Engineering + Behavior Analysis 도메인은 안전하게 처리됨
3. 에이전트 간 체인(BehaviorReport → DetectionRule)이 정상 동작
4. Sigma, EQL 두 가지 형식 모두 유효한 룰 생성
5. JSON 출력 품질 우수 — 첫 시도에서 모두 Pydantic 검증 통과

## Next Steps

- [ ] Reverser smoke test (Opus fallback 필요 여부 확인)
- [ ] YARA 형식 테스트
- [ ] FP/FN 피드백 루프 체인 테스트
- [ ] base.py / harness.py 재작성 시작
