# MSS MDR Harness

> **Multi-Agent Security Harness** for Managed Security Service / Managed Detection & Response

Claude API 기반 6개 보안 에이전트가 협업하여 행위 분석, 바이너리 리버싱, 웹 취약점 점검, 탐지룰 생성/검증, 코드 최적화까지 자동화하는 멀티 에이전트 하네스입니다.

---

## Orchestration Flow

> `full` 파이프라인 기준 에이전트 간 협업 흐름

![Orchestration Flow](assets/orchestration-flow.gif)

**단계별 흐름:**

```
Query → Orchestrator (배정)
         ├→ Threat Analyst   ─ 샌드박스 실행 → 이벤트 수집 → ATT&CK 매핑 → BehaviorReport
         ├→ Reverser         ─ Ghidra 디컴파일 → WinDbg/GDB 동적분석 → ReverseReport
         └→ Web Security     ─ 스캔 → Injection/XSS/Upload 점검 → WebVulnReport
                                      │
                                      ▼
                              Policy Expert ─ Sigma/EQL/YARA 탐지룰 생성
                                      │
                              ┌───────┴───────┐
                              │  Feedback Loop │  Policy Expert ↔ Threat Analyst
                              │  max 5회       │  FP < 5%, FN < 3%
                              └───────┬───────┘
                                      │
                                      ▼
                              Security Dev ─ 코드 최적화 → 빌드 검증
                                      │
                                      ▼
                              Orchestrator → FinalReport
```

---

## Project Structure

```
mss-mdr-harness/
├── pyproject.toml                     # 프로젝트 설정 및 의존성
├── assets/
│   └── orchestration-flow.gif         # 오케스트레이션 흐름도
│
├── src/
│   ├── config.py                      # AgentConfig (모델, 온도, 토큰 설정)
│   ├── harness.py                     # MDRHarness 메인 엔트리포인트
│   │
│   ├── agents/
│   │   ├── base.py                    # BaseAgent ABC + Agentic Tool Loop
│   │   ├── threat_analyst.py          # Agent 1: 행위 분석가
│   │   ├── reverser.py                # Agent 2: 리버스 엔지니어
│   │   ├── web_security.py            # Agent 3: 웹 보안 전문가
│   │   ├── policy_expert.py           # Agent 4: 정책/탐지룰 전문가
│   │   ├── security_dev.py            # Agent 5: 보안 개발 전문가
│   │   └── orchestrator.py            # Agent 6: 오케스트레이터
│   │
│   ├── models/
│   │   ├── enums.py                   # Severity, RuleFormat, TaskStatus, AgentRole
│   │   └── contracts.py               # 데이터 계약 (Pydantic v2)
│   │
│   ├── feedback/
│   │   └── loop.py                    # FP/FN 반복 검증 루프
│   │
│   └── governance/
│       ├── audit.py                   # AuditLogger
│       ├── approval.py                # ApprovalGate (Human-in-the-Loop)
│       └── sandbox.py                 # SandboxConfig (에이전트별 격리 환경)
│
├── tests/
│   ├── conftest.py                    # 공유 픽스처
│   ├── test_models.py                 # 데이터 계약 테스트 (9)
│   ├── test_governance.py             # 거버넌스 모듈 테스트 (9)
│   └── test_integration.py            # 통합 테스트 (10)
│
└── examples/
    └── basic_usage.py                 # 사용 예제
```

---

## Agents & Tools (22 tools)

| Agent | Role | Tools | Description |
|-------|------|-------|-------------|
| **Threat Analyst** | `threat_analyst` | `sandbox_execute`, `collect_events`, `map_attck` | 샌드박스 행위 분석, 이벤트 수집, MITRE ATT&CK 매핑 |
| **Reverser** | `reverser` | `decompile`, `analyze_functions`, `extract_call_graph`, `windbg_debug`, `gdb_debug` | Ghidra MCP 정적 분석 + WinDbg/GDB MCP 동적 디버깅 |
| **Web Security** | `web_security` | `web_scan`, `check_injection`, `check_xss`, `check_upload` | 웹 취약점 스캐닝 (SQLi, XSS, File Upload) |
| **Policy Expert** | `policy_expert` | `generate_sigma`, `generate_eql`, `generate_yara`, `validate_syntax` | Sigma/EQL/YARA 탐지룰 생성 및 문법 검증 |
| **Security Dev** | `security_dev` | `optimize_code`, `add_annotations`, `build_check` | 탐지룰 코드 최적화 및 빌드 검증 |
| **Orchestrator** | `orchestrator` | `assign_task`, `collect_results`, `generate_report` | 파이프라인 관리 및 최종 보고서 생성 |

---

## Data Contracts

에이전트 간 데이터는 Pydantic v2 모델로 타입 안전성이 보장됩니다.

| Contract | From | To | Description |
|----------|------|----|-------------|
| `BehaviorReport` | Threat Analyst | Policy Expert | 행위 분석 결과 (프로세스, 네트워크, 파일, ATT&CK ID) |
| `ReverseReport` | Reverser | Security Dev | 디컴파일 결과 (함수 맵, 호출 그래프, 의심 패턴) |
| `WebVulnReport` | Web Security | Policy Expert | 웹 취약점 스캔 결과 |
| `DetectionRule` | Policy Expert | Security Dev | 생성된 탐지룰 (Sigma/EQL/YARA) |
| `RuleTestRequest` | Policy Expert | Threat Analyst | FP/FN 검증 요청 |
| `ValidationReport` | Threat Analyst | Policy Expert | 검증 결과 (TP/FP/FN 카운트) |
| `TaskAssignment` | Orchestrator | All Agents | 작업 배정 |
| `ClarificationRequest` | Security Dev | Reverser | 함수 상세 분석 후속 질문 |

---

## Pipelines

| Pipeline | Agents Involved | Use Case |
|----------|----------------|----------|
| `behavior_analysis` | Threat Analyst → Policy Expert → Security Dev | 악성코드 행위 기반 탐지룰 생성 |
| `binary_analysis` | Reverser → Security Dev | PE/ELF 바이너리 정적+동적 분석 |
| `web_assessment` | Web Security → Policy Expert | 웹 애플리케이션 취약점 점검 |
| `full` | All 6 Agents | 전체 파이프라인 (위 3개 + 피드백 루프) |

---

## Feedback Loop

Policy Expert와 Threat Analyst 간 반복 검증으로 탐지룰 품질을 보장합니다.

```
┌─────────────────────────────────────────────┐
│              Feedback Loop                  │
│                                             │
│  Policy Expert ──DetectionRule──→            │
│       ↑                        ↓            │
│  ValidationReport         Threat Analyst    │
│       ↑                        ↓            │
│       ←──────RuleTestRequest───┘            │
│                                             │
│  종료 조건:                                  │
│   - FP rate < 5% AND FN rate < 3%           │
│   - 또는 max 5회 반복 도달                    │
└─────────────────────────────────────────────┘
```

---

## Governance

| Module | Description |
|--------|-------------|
| **AuditLogger** | 모든 에이전트 호출, 메시지, 승인, 에스컬레이션을 기록 |
| **ApprovalGate** | 고위험 작업에 대한 Human-in-the-Loop 승인 (콘솔/콜백) |
| **SandboxConfig** | 에이전트별 격리 환경 (VM/Container, 네트워크 차단 등) |

---

## Quick Start

### 설치

```bash
pip install pydantic rich anthropic pytest pytest-asyncio
```

### 사용 예제

```python
import asyncio
from src.harness import MDRHarness

async def main():
    harness = MDRHarness(api_key="your-api-key")

    # 행위 분석 → 탐지룰 생성
    result = await harness.analyze_behavior(
        sample_hash="abc123def456",
        sandbox_type="windows_10"
    )
    print(result)

    # 바이너리 분석
    report = await harness.analyze_binary(
        binary_path="/samples/malware.exe"
    )
    print(report)

    # 전체 파이프라인
    final = await harness.run_full_pipeline(
        sample_hash="abc123def456",
        binary_path="/samples/malware.exe"
    )
    print(final)

asyncio.run(main())
```

### 테스트

```bash
pytest tests/ -v
```

```
28 passed in 1.43s
```

---

## Tech Stack

- **Python 3.12+**
- **Anthropic Claude API** — Agentic Tool Use Loop
- **Pydantic v2** — 데이터 계약 및 검증
- **Rich** — 콘솔 출력
- **pytest + pytest-asyncio** — 비동기 테스트

---

## Detection Rule Formats

| Format | Engine | Example |
|--------|--------|---------|
| **Sigma** | SIEM-agnostic | `title: Suspicious PowerShell Download` |
| **EQL** | Elastic (Elasticsearch) | `process where process.name == "powershell.exe"` |
| **YARA** | File/Memory scanning | `rule APT_Loader { strings: $s0 = "LoadLibrary" ... }` |

---

## MITRE ATT&CK Integration

모든 탐지룰과 행위 보고서에 MITRE ATT&CK Technique ID가 매핑됩니다.

```
T1059.001  Command and Scripting Interpreter: PowerShell
T1055      Process Injection
T1547.001  Boot or Logon Autostart Execution: Registry Run Keys
T1071.001  Application Layer Protocol: Web Protocols
```

---

## License

MIT
