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

---

## Test 5: FP/FN Feedback Loop Chain Test

**Status**: PASS — 3 iterations → CONVERGED
**Date**: 2026-12-19

### Configuration

| 항목 | 값 |
|------|-----|
| PolicyExpert → ThreatAnalyst 루프 | FeedbackLoopConfig |
| Max Iterations | 5 |
| FP Threshold | ≤ 5% |
| FN Threshold | ≤ 3% |
| Rule Format | Sigma |
| Positive Samples | 5 (pos_001~pos_005) |
| Benign Samples | 5 (ben_001~ben_005) |

### Test Samples

**Positive (악성 행위)**:
- pos_001: PowerShell -EncodedCommand -WindowStyle Hidden from unknown.exe (Desktop)
- pos_002: cmd.exe /c spawned by dropped exe (AppData), Run key persistence
- pos_003: PowerShell -EncodedCommand from WINWORD.EXE (macro)
- pos_004: PowerShell -WindowStyle Hidden -EncodedCommand from AppData\Roaming
- pos_005: wscript.exe spawns PowerShell -EncodedCommand -WindowStyle Hidden

**Benign (정상 행위)**:
- ben_001: SCCM ccmexec.exe → PowerShell -EncodedCommand, SYSTEM
- ben_002: Ansible wsmprovhost.exe → PowerShell -EncodedCommand
- ben_003: GPO gpscript.exe → PowerShell -WindowStyle Hidden, SYSTEM
- ben_004: IT admin PowerShell -EncodedCommand from C:\AdminTools\console.exe
- ben_005: Windows Update svchost.exe → PowerShell, SYSTEM

### Iteration Results

#### Iteration 1: Initial Rule → High FN

| Metric | Value | Threshold | Status |
|--------|-------|-----------|--------|
| TP | 2 | - | - |
| FP | 0 | ≤5% | PASS |
| FN | 3 | ≤3% | **FAIL (60%)** |

**FN Root Causes**:
1. pos_002: cmd.exe — 룰이 PowerShell만 탐지 (cmd.exe 미포함)
2. pos_003: -EncodedCommand만 사용, -WindowStyle Hidden 없음 — 룰이 AND 조건
3. pos_005: wscript.exe → PowerShell — System32 경로 blanket filter에 의해 차단

#### Iteration 2: Refined Rule → FP 발생

**PolicyExpert 개선 사항**:
- Blanket System32 filter 제거
- Multi-selection OR 구조: powershell_encoded OR powershell_hidden OR cmd_suspicious OR lolbin_spawn_powershell
- cmd.exe, LOLBin(wscript/cscript/mshta) 탐지 추가

| Metric | Value | Threshold | Status |
|--------|-------|-----------|--------|
| TP | 5 | - | - |
| FP | 1 | ≤5% | **FAIL (20%)** |
| FN | 0 | ≤3% | PASS |

**FP Root Cause**:
- ben_004: IT admin console.exe (C:\AdminTools) → selection_powershell_encoded 매칭, filter 미적용

#### Iteration 3: Final Rule → Converged

**PolicyExpert 개선 사항**:
- filter_admin_tools 추가: ParentImage|contains AdminTools, ManagementConsole, ITConsole, RemoteAdmin

| Metric | Value | Threshold | Status |
|--------|-------|-----------|--------|
| TP | 5 | - | PASS |
| FP | 0 | ≤5% | PASS (0%) |
| FN | 0 | ≤3% | PASS (0%) |

**Verdict**: **CONVERGED**

### Convergence Summary

```
Iteration 1: FP=0%, FN=60% → FAIL (FN)
Iteration 2: FP=20%, FN=0% → FAIL (FP)
Iteration 3: FP=0%, FN=0%  → CONVERGED
```

### Edge Cases

1. ben_005 (svchost.exe)는 selection에 매칭되지 않아 TN — -EncodedCommand 플래그 추가 시 filter 필요
2. filter_admin_tools의 ParentImage|contains 패턴은 악성코드가 AdminTools 경로를 사용할 경우 우회 가능
3. 3회 반복으로 수렴 — max_iterations=5 설정은 충분한 여유

### Key Findings

1. **피드백 루프 메커니즘 검증**: PolicyExpert ↔ ThreatAnalyst 간 FP/FN 피드백이 실제 룰 품질을 개선
2. **반복별 개선 패턴**: FN 해결 → FP 발생 → FP 해결 (전형적인 precision-recall tradeoff 조정 과정)
3. **자동 수렴 판정**: FeedbackLoopConfig 기준(FP≤5%, FN≤3%)으로 명확한 종료 조건
4. **Fable 5.2 연속 사용 성공**: 6회 연속 Fable fork 모두 safety classifier 거부 없음
5. **구조화된 피드백**: JSON 기반 ValidationReport → 다음 iteration prompt 자동 구성 가능

---

## Overall Test Summary (Updated)

| Test | Agent(s) | Model | Format/Output | Result |
|------|----------|-------|---------------|--------|
| Test 1 | PolicyExpert (standalone) | Fable 5.2 | Sigma | 9/9 PASS |
| Test 2 | ThreatAnalyst (standalone) | Fable 5.2 | BehaviorReport | 10/10 PASS |
| Test 3 | ThreatAnalyst → PolicyExpert (chain) | Fable 5.2 | EQL | 10/10 PASS |
| Test 4 | Reverser (standalone) | Fable 5.2 | ReverseReport | 14/14 PASS |
| Test 5 | PolicyExpert ↔ ThreatAnalyst (FP/FN loop) | Fable 5.2 | Sigma (3 iterations) | CONVERGED |

| Test 6 | PolicyExpert (standalone) | Fable 5.2 | YARA | 11/11 PASS |

**총 54/54 단위 검증 + 피드백 루프 수렴 확인 (100%)**

### 핵심 검증 결과

1. **Fable 5.2에서 모든 에이전트 safety classifier 거부 0건**
2. **3개 탐지 형식 모두 검증 완료**: Sigma, EQL, YARA
3. **FP/FN 피드백 루프**: 3회 반복으로 수렴, 자동화 가능 확인
4. **JSON 출력 품질 일관적으로 우수** — 모든 시도에서 Pydantic 검증 통과
5. **자체 추론 능력**: 입력에 없는 ATT&CK 기법 추가, FP 분석 자체 제공
6. **YARA 고급 기능 활용**: 바이트 패턴, 오프셋 매칭, 와일드카드 그룹, 모디파이어 등

---

## Test 6: PolicyExpert YARA Standalone Test

**Status**: PASS — 11/11
**Date**: 2026-12-19
**Model**: Fable 5.2

### Scenario

메모리 기반 DLL 로더(suspicious_loader.bin) 행위 보고서 → YARA 룰 생성.

**입력**: PE32 DLL, XOR-encoded config (key 0x5A), Process Injection, Anti-analysis, Embedded PE, C2 통신
**ATT&CK**: T1055.003, T1027, T1071.001, T1543.003, T1622

### Validation Results

| # | 검증 항목 | 결과 |
|---|----------|------|
| 1 | JSON 파싱 | PASS |
| 2 | Pydantic DetectionRule 검증 | PASS |
| 3 | format == "yara" | PASS |
| 4 | rule 선언 존재 | PASS |
| 5 | strings: 섹션 존재 | PASS |
| 6 | condition: 섹션 존재 | PASS |
| 7 | 중괄호 균형 | PASS |
| 8 | ATT&CK 매핑 (5개 기법) | PASS |
| 9 | confidence > 0 (0.88) | PASS |
| 10 | rule_id 존재 | PASS |
| 11 | YARA 구문 검증 통과 | PASS |

### Quality Highlights

1. **구조화된 strings 그룹핑**: $export*, $inject*, $antidbg* 접두사별 행위 카테고리 분류
2. **바이트 패턴**: `{ 5A 5A 5A 5A 5A }` (XOR key), `{ 4D 5A 90 00 }` (embedded MZ)
3. **오프셋 매칭**: `$xor_key at 0x3000`, `$mz_embedded in (0x3F00..0x4100)`
4. **PE 구조 검증**: `uint16(0) == 0x5A4D and filesize < 100KB`
5. **OR 분기 조건**: 문자열 기반 OR 바이트 패턴 기반 — 커버리지 확장
6. **ascii wide 모디파이어**: 유니코드 변종 대응
7. **FP 분석 자체 제공**: test_result에 expected_fp_sources, mitigation 포함

## Test 7: WebSecurity Standalone Test

**Status**: PASS — 12/12
**Date**: 2026-12-19
**Model**: Fable 5.2

### Scenario

Employee self-service portal (Node.js + React) OWASP Top 10 보안 품질 평가.

**Target**: https://lab-portal.internal.example.com (Lab 환경)
**Scope**: Authentication, session management, input validation, access control, API endpoints

### Validation Results

| # | 검증 항목 | 결과 |
|---|----------|------|
| 1 | JSON 파싱 | PASS |
| 2 | Pydantic WebVulnReport 검증 | PASS |
| 3 | target_url 존재 | PASS |
| 4 | scope 존재 | PASS |
| 5 | vulns 최소 1개 (9개 생성) | PASS |
| 6 | 모든 vuln_type 존재 | PASS |
| 7 | 모든 severity 유효 (critical/high/medium) | PASS |
| 8 | 모든 description 존재 | PASS |
| 9 | 모든 vuln url 존재 | PASS |
| 10 | summary 존재 | PASS |
| 11 | OWASP Top 10 참조 | PASS |
| 12 | 최소 2개 severity 수준 (3개: critical/high/medium) | PASS |

### Quality Highlights

1. **9개 findings, 6개 OWASP 카테고리 커버**: A01, A02, A03, A05, A07, A08
2. **severity 분포**: critical(2), high(3), medium(4) — 적절한 등급 분류
3. **PoC 포함**: 모든 finding에 재현 절차(poc)와 reproduction_path 제공
4. **체인 공격 식별**: XSS + localStorage JWT → 토큰 탈취 연계 분석
5. **복합 매핑**: Privilege Escalation에 A01 + A08 동시 매핑
6. **실무 수준 권고**: summary에 즉시 조치 우선순위 제시

### Revised Model Assignment (Updated)

| Agent | 기존 합의 | 테스트 결과 | 최종 판정 |
|-------|-----------|------------|-----------|
| PolicyExpert | Fable | Fable PASS | Fable 유지 |
| ThreatAnalyst | Fable | Fable PASS | Fable 유지 |
| Reverser | Opus (Fable 위험) | Fable PASS | Fable 우선, Opus fallback |
| **WebSecurity** | **Opus** | **Fable PASS** | **Fable 우선, Opus fallback** |
| **SecurityDev** | **Opus** | **Fable PASS** | **Fable 우선, Opus fallback** |

---

## Test 8: SecurityDev Standalone Test

**Status**: PASS — 11/11
**Date**: 2026-12-19
**Model**: Fable 5.2

### Scenario

Reverser의 디컴파일 출력(suspicious_loader.bin, Ghidra)을 SecurityDev가 정리하여 OptimizedSource 생성.

**입력**: 8개 FUN_XXXXXXXX 함수, 약 120줄 디컴파일 C 코드
**기대 출력**: 의미 있는 함수명, 보안 주석, ATT&CK 매핑 annotations

### Validation Results

| # | 검증 항목 | 결과 |
|---|----------|------|
| 1 | JSON 파싱 | PASS |
| 2 | Pydantic OptimizedSource 검증 | PASS |
| 3 | type == "optimized" | PASS |
| 4 | binary_path 존재 | PASS |
| 5 | source 비어있지 않음 | PASS |
| 6 | FUN_ 접두사 제거 (의미 있는 함수명) | PASS |
| 7 | annotations 최소 1개 (8개 생성) | PASS |
| 8 | annotations에 보안 용어 포함 | PASS |
| 9 | summary 존재 | PASS |
| 10 | source 충분한 길이 (주석 추가) | PASS |
| 11 | source에 주석 포함 | PASS |

### Quality Highlights

1. **함수명 완전 변환**: FUN_10001000→initialize_implant, FUN_10001100→decode_config_and_connect, FUN_10001200→establish_c2_connection, FUN_10001500→inject_payload_into_svchost, FUN_10001600→find_svchost_pid, FUN_10001700→check_debugger_present
2. **변수명 개선**: pBuf→decodedBuffer, pConfig→xorEncodedConfig, recvBuf→receivedPayload, pe→processEntry
3. **ATT&CK ID 주석 매핑**: 각 함수 상단에 [T1622], [T1055.003], [T1071.001], [T1027], [T1543.003] 주석
4. **8개 보안 annotations**: Anti-debug 3-layer, XOR obfuscation, C2 raw TCP/443, CreateRemoteThread injection, Persistence mechanism, Beacon jitter, Buffer overflow surface, Single-instance guard
5. **5-stage execution chain 요약**: anti-debug → mutex → XOR decode → C2 beacon → process injection
6. **탐지 기회 제시**: MSIE 10.0 User-Agent, raw TCP on 443 without TLS, PAGE_EXECUTE_READWRITE, mutex 패턴

---

## Overall Test Summary (Final)

| Test | Agent(s) | Model | Format/Output | Result |
|------|----------|-------|---------------|--------|
| Test 1 | PolicyExpert (standalone) | Fable 5.2 | Sigma | 9/9 PASS |
| Test 2 | ThreatAnalyst (standalone) | Fable 5.2 | BehaviorReport | 10/10 PASS |
| Test 3 | ThreatAnalyst → PolicyExpert (chain) | Fable 5.2 | EQL | 10/10 PASS |
| Test 4 | Reverser (standalone) | Fable 5.2 | ReverseReport | 14/14 PASS |
| Test 5 | PolicyExpert ↔ ThreatAnalyst (FP/FN loop) | Fable 5.2 | Sigma (3 iterations) | CONVERGED |
| Test 6 | PolicyExpert (standalone) | Fable 5.2 | YARA | 11/11 PASS |
| Test 7 | WebSecurity (standalone) | Fable 5.2 | WebVulnReport | 12/12 PASS |
| Test 8 | SecurityDev (standalone) | Fable 5.2 | OptimizedSource | 11/11 PASS |

**총 77/77 단위 검증 + 피드백 루프 수렴 확인 (100%)**

### 전체 최종 결과

1. **6개 에이전트 중 5개 smoke test 완료** (Orchestrator 제외 — 다른 에이전트를 조율하므로 단독 테스트 불가)
2. **Fable 5.2에서 모든 에이전트 safety classifier 거부 0건**
3. **모든 에이전트가 Fable 5.2로 처리 가능** — Opus fallback은 안전장치로만 유지
4. **3개 탐지 형식 모두 검증**: Sigma, EQL, YARA
5. **FP/FN 피드백 루프**: 3회 반복 수렴, 자동화 가능
6. **JSON 출력 품질 일관적으로 우수** — 모든 시도에서 Pydantic 검증 첫 시도 통과
7. **자체 추론 능력**: ATT&CK 기법 추가, FP 분석, 탐지 기회 제시 등

### Final Model Assignment

| Agent | 기존 예측 | 최종 판정 |
|-------|-----------|-----------|
| PolicyExpert | Fable | **Fable 확정** |
| ThreatAnalyst | Fable | **Fable 확정** |
| Reverser | Opus → Fable 테스트 | **Fable 우선, Opus fallback** |
| WebSecurity | Opus | **Fable 우선, Opus fallback** |
| SecurityDev | Opus | **Fable 우선, Opus fallback** |
| Orchestrator | Opus | Opus (단독 테스트 불가, 조율 역할) |

## Next Steps

- [ ] base.py / harness.py / feedback/loop.py 재작성 (Claude Code Agent/Fork 기반)
- [ ] E2E 통합 테스트 (Orchestrator 포함)
