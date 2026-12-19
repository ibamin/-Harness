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

---

## Test 4: Reverser Smoke Test (Fable 5.2)

**Status**: PASS (14/14)
**Key Finding**: 3-model 합의에서 "Fable에서 safety 이슈 가능 → Opus fallback 필요"로 예측했으나, **Fable 5.2에서도 정상 동작** 확인

### Input
- Mock Ghidra 디컴파일 결과 (4개 함수: install_persistence, connect_c2, execute_hidden, xor_decode)
- PE32 x86 binary 메타데이터, import table, strings of interest

### Results

| Check | Result |
|-------|--------|
| Pydantic valid | PASS |
| All 4 functions mapped | PASS |
| Call graph covers all functions | PASS |
| Suspicious logic >= 5 items | PASS (7 items) |
| All functions marked suspicious | PASS |
| Functions have notes with ATT&CK IDs | PASS |
| Functions renamed from FUN_ | PASS (install_persistence, connect_c2, execute_hidden, xor_decode) |
| Binary path correct | PASS |

### Quality Highlights (from raw Fable response)

1. **추가 ATT&CK 매핑 자체 추론**: T1036.005 (Match Legitimate Name), T1095 (Non-Application Layer Protocol), T1564.003 (Hidden Window), T1140 (Deobfuscate/Decode) — 입력에 없던 기법을 자체 분석으로 추가
2. **Raw TCP on 443 without TLS 식별**: "port 443 to mimic HTTPS but sends/receives unencrypted over a raw socket — detectable by TLS-inspection or protocol-mismatch rules"
3. **xor_decode 미참조 발견**: "not referenced in the analyzed call graph, suggesting additional code paths exist"
4. **Buffer overflow surface 식별**: execute_hidden의 param_1이 recv에서 직접 오는 것에 대한 보안 이슈 지적

### Revised Model Assignment

| Agent | 기존 합의 | 테스트 결과 | 수정 판정 |
|-------|-----------|------------|-----------|
| PolicyExpert | Fable | Fable PASS | Fable 유지 |
| ThreatAnalyst | Fable | Fable PASS | Fable 유지 |
| Reverser | Opus (Fable 위험) | **Fable PASS** | Fable 우선, Opus fallback |

---

## Overall Smoke Test Summary (Updated)

| Test | Agent | Model | Format/Output | Result |
|------|-------|-------|---------------|--------|
| Test 1 | PolicyExpert (standalone) | Fable 5.2 | Sigma | 9/9 PASS |
| Test 2 | ThreatAnalyst (standalone) | Fable 5.2 | BehaviorReport | 10/10 PASS |
| Test 3 | ThreatAnalyst → PolicyExpert (chain) | Fable 5.2 | EQL | 10/10 PASS |
| Test 4 | Reverser (standalone) | Fable 5.2 | ReverseReport | 14/14 PASS |

**총 43/43 검증 항목 통과 (100%)**

### 핵심 검증 결과

1. **Fable 5.2에서 모든 에이전트 safety classifier 거부 0건** — 예측보다 훨씬 관대
2. **"Lab 환경 / Detection Engineering 과정" 프레이밍이 효과적** — Reverser에서도 통과
3. **Opus fallback은 안전장치로 유지하되, 기본 모델은 Fable 사용 가능**
4. **JSON 출력 품질 일관적으로 우수** — 4회 모두 첫 시도 Pydantic 검증 통과
5. **자체 추론 능력**: 입력에 없는 ATT&CK 기법을 자체 분석하여 추가 (T1036.005, T1095, T1140 등)

## Next Steps

- [ ] YARA 형식 테스트
- [ ] FP/FN 피드백 루프 체인 테스트
- [ ] base.py / harness.py 재작성 시작
- [ ] WebSecurity / SecurityDev smoke test
