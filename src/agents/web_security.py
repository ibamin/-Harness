"""Web Security agent (Agent 3).

Reviews the security quality of a web application against the OWASP Top 10,
identifies improvement points, and produces a WebVulnReport. Operates only
within the authorized scope and a scoped-network sandbox.
"""

from __future__ import annotations

import hashlib
import json
import logging
import time
from typing import Any

from pydantic import BaseModel, ValidationError

from ..config import AgentConfig
from ..governance.audit import AuditLogger
from ..governance.sandbox import SandboxConfig
from ..models.contracts import VulnFinding, WebVulnReport
from ..models.enums import AgentRole, Severity
from .base import BaseAgent, ToolResult

logger = logging.getLogger(__name__)


SYSTEM_PROMPT = """당신은 웹 애플리케이션 보안 전문가입니다. OWASP Top 10 기준으로 \
웹 애플리케이션의 보안 품질을 점검하고 개선점을 보고합니다.

원칙:
- 사전에 승인된 범위(scope) 내에서만 점검을 수행합니다.
- 인젝션, XSS, 안전하지 않은 업로드, 접근 제어 미흡, 보안 설정 오류 등 \
OWASP Top 10 관점의 품질 이슈를 식별합니다.
- 각 발견에는 위치(URL), 심각도, 설명, 재현 경로, 개선 권고를 포함합니다.
- 발견은 방어적 개선을 목적으로 하며, 영향도를 과장하지 않고 사실에 근거합니다.
- 점검은 범위가 제한된(scoped) 격리 환경에서 수행합니다.

출력은 항상 요청된 스키마에 맞는 단일 JSON 객체로만 응답합니다."""


class WebSecurityAgent(BaseAgent):
    """Agent 3: OWASP Top 10 web application review."""

    role = AgentRole.WEB_SECURITY
    system_prompt = SYSTEM_PROMPT

    def __init__(
        self,
        config: AgentConfig | None = None,
        audit_logger: AuditLogger | None = None,
        client: Any | None = None,
        sandbox: SandboxConfig | None = None,
    ):
        super().__init__(config=config, audit_logger=audit_logger, client=client)
        self._sandbox = sandbox

    # ------------------------------------------------------------------ tools
    def get_tools(self) -> list[dict[str, Any]]:
        return [
            {
                "name": "web_scan",
                "description": (
                    "승인된 범위 내 대상에 대해 자동 보안 품질 점검을 수행하여 "
                    "엔드포인트/파라미터를 수집하고 1차 이슈를 식별한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "target_url": {"type": "string"},
                        "scope": {
                            "type": "string",
                            "description": "점검 허용 범위(도메인/경로 패턴).",
                        },
                        "auth": {
                            "type": "object",
                            "description": "인증 정보(세션/토큰 등). 선택.",
                        },
                    },
                    "required": ["target_url"],
                },
            },
            {
                "name": "check_injection",
                "description": (
                    "입력 파라미터에 대한 인젝션(SQL/명령/LDAP 등) 처리 안전성을 점검한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "target_url": {"type": "string"},
                        "parameters": {
                            "type": "array",
                            "items": {"type": "string"},
                            "description": "점검할 파라미터 목록.",
                        },
                    },
                    "required": ["target_url"],
                },
            },
            {
                "name": "check_xss",
                "description": (
                    "반사형/저장형/DOM 기반 XSS에 대한 출력 인코딩/필터링 적절성을 점검한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "target_url": {"type": "string"},
                        "parameters": {
                            "type": "array",
                            "items": {"type": "string"},
                        },
                    },
                    "required": ["target_url"],
                },
            },
            {
                "name": "check_upload",
                "description": (
                    "파일 업로드 기능의 확장자/MIME 검증, 저장 경로, 실행 가능성 등 "
                    "안전성을 점검한다."
                ),
                "input_schema": {
                    "type": "object",
                    "properties": {
                        "target_url": {"type": "string"},
                        "upload_endpoint": {"type": "string"},
                    },
                    "required": ["target_url"],
                },
            },
        ]

    # --------------------------------------------------------- tool handlers
    def _register_tool_handlers(self) -> None:
        self.register_handler("web_scan", self._handle_web_scan)
        self.register_handler("check_injection", self._handle_check_injection)
        self.register_handler("check_xss", self._handle_check_xss)
        self.register_handler("check_upload", self._handle_check_upload)

    @staticmethod
    def _seed(value: str) -> int:
        """Stable per-input seed so simulated results are reproducible."""
        return int(hashlib.sha256(value.encode("utf-8")).hexdigest()[:8], 16)

    @staticmethod
    def _url_of(input: dict[str, Any]) -> str:
        """Accept both ``url`` and the schema's ``target_url``."""
        return str(input.get("url") or input.get("target_url") or "")

    @staticmethod
    def _params_of(input: dict[str, Any], default: str) -> list[str]:
        """Accept a single ``parameter`` or a ``parameters`` list."""
        params = input.get("parameters")
        if isinstance(params, str):
            params = [params]
        params = [str(p) for p in (params or []) if p]
        single = input.get("parameter")
        if single and str(single) not in params:
            params.insert(0, str(single))
        return params or [default]

    def _handle_web_scan(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated automated review of the in-scope target."""
        target_url = self._url_of(input)
        if not target_url:
            return {"status": "error", "error": "target_url is required"}
        scope = str(input.get("scope") or target_url)
        scan_type = str(input.get("scan_type") or "baseline")
        seed = self._seed(target_url)
        base = target_url.rstrip("/")
        endpoints = [
            {"url": f"{base}/search", "method": "GET", "parameters": ["q"]},
            {"url": f"{base}/login", "method": "POST",
             "parameters": ["username", "password"]},
            {"url": f"{base}/board/view", "method": "GET", "parameters": ["id"]},
            {"url": f"{base}/upload", "method": "POST", "parameters": ["file"]},
        ]
        preliminary = [
            {"type": "security_misconfiguration", "severity": "low",
             "detail": "보안 응답 헤더(CSP, X-Content-Type-Options) 미설정"},
            {"type": "information_disclosure", "severity": "info",
             "detail": "Server 헤더에 제품 버전 노출"},
        ]
        return {
            "target_url": target_url,
            "scope": scope,
            "scan_type": scan_type,
            "authenticated": bool(input.get("auth")),
            "scan_id": f"scan-{seed:08x}",
            "endpoints": endpoints,
            "preliminary_findings": preliminary,
            "findings_count": len(preliminary),
            "scan_duration_sec": 30 + seed % 90,
            "status": "completed",
            "simulated": True,
        }

    def _handle_check_injection(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated input-handling (injection) safety check."""
        url = self._url_of(input)
        if not url:
            return {"error": "url is required"}
        params = self._params_of(input, default="id")
        findings = [
            {
                "type": "sql_injection",
                "severity": "high",
                "parameter": param,
                "detail": (
                    f"'{param}' 파라미터 입력이 쿼리에 직접 결합되는 것으로 보이는 "
                    "응답 차이(오류 메시지/응답 시간) 관찰. 매개변수화 쿼리 적용 권고."
                ),
            }
            for param in params
            if self._seed(f"{url}|{param}|inj") % 2 == 0
        ]
        return {
            "url": url,
            "parameter": params[0],
            "parameters": params,
            "tested_payloads": 24 * len(params),
            "findings": findings,
            "simulated": True,
        }

    def _handle_check_xss(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated output-encoding (XSS) check."""
        url = self._url_of(input)
        if not url:
            return {"error": "url is required"}
        params = self._params_of(input, default="q")
        contexts = ("html_body", "html_attribute", "javascript_string")
        findings = []
        for param in params:
            seed = self._seed(f"{url}|{param}|xss")
            if seed % 2 == 0:
                findings.append(
                    {
                        "type": "reflected_xss",
                        "severity": "medium",
                        "parameter": param,
                        "context": contexts[seed % len(contexts)],
                        "detail": (
                            f"'{param}' 값이 출력 인코딩 없이 응답에 반영됨. "
                            "컨텍스트별 출력 인코딩 및 CSP 적용 권고."
                        ),
                    }
                )
        return {
            "url": url,
            "parameter": params[0],
            "parameters": params,
            "tested_payloads": 18 * len(params),
            "findings": findings,
            "simulated": True,
        }

    def _handle_check_upload(self, input: dict[str, Any]) -> dict[str, Any]:
        """Simulated file-upload validation check."""
        url = self._url_of(input)
        if not url:
            return {"error": "url is required"}
        endpoint = str(
            input.get("endpoint") or input.get("upload_endpoint") or "/upload"
        )
        tested = [".jsp", ".php", ".aspx", ".html", ".svg", ".exe", ".phtml", ".png"]
        seed = self._seed(f"{url}|{endpoint}|upload")
        findings = []
        if seed % 2 == 0:
            findings.append(
                {
                    "type": "unrestricted_file_upload",
                    "severity": "high",
                    "allowed_dangerous": [".phtml", ".svg"],
                    "detail": (
                        "확장자 검증이 차단 목록 기반이라 일부 실행 가능 확장자가 허용됨. "
                        "허용 목록 방식 검증 및 웹 루트 외부 저장 권고."
                    ),
                }
            )
        return {
            "url": url,
            "endpoint": endpoint,
            "tested_extensions": len(tested),
            "findings": findings,
            "simulated": True,
        }

    # ------------------------------------------------------ tool-history fallback
    def _data_from_tools(
        self, target_url: str, scope: str, tool_history: list[ToolResult]
    ) -> dict[str, Any]:
        """Build WebVulnReport-shaped data from tool results when the LLM
        produced no usable final text."""
        if not tool_history:
            return {}

        vulns: list[dict[str, Any]] = []
        seen: set[tuple[str, str, str]] = set()
        scan_duration: float | None = None

        for entry in tool_history:
            result = entry.result
            if isinstance(result, str):
                try:
                    result = json.loads(result)
                except json.JSONDecodeError:
                    continue
            if not isinstance(result, dict) or "error" in result:
                continue

            url = str(result.get("url") or result.get("target_url") or target_url)
            if entry.tool_name == "web_scan":
                scan_duration = result.get("scan_duration_sec", scan_duration)
                findings = result.get("preliminary_findings", [])
            else:
                findings = result.get("findings", [])

            for finding in findings:
                if not isinstance(finding, dict):
                    continue
                vuln_type = str(finding.get("type", entry.tool_name))
                location = str(finding.get("parameter") or result.get("endpoint") or "")
                key = (vuln_type, url, location)
                if key in seen:
                    continue
                seen.add(key)
                description = str(
                    finding.get("detail") or finding.get("context") or vuln_type
                )
                vulns.append(
                    {
                        "vuln_type": vuln_type,
                        "url": url,
                        "severity": finding.get("severity", "info"),
                        "description": description,
                        "poc": "",
                        "reproduction_path": (
                            f"{entry.tool_name}"
                            + (f" -> {location}" if location else "")
                        ),
                    }
                )

        data: dict[str, Any] = {
            "target_url": target_url,
            "scope": scope,
            "vulns": vulns,
            "summary": (
                "LLM 최종 응답이 없어 도구 실행 결과"
                f"({len(tool_history)}건)를 기반으로 구성한 보고서입니다."
            ),
        }
        if isinstance(scan_duration, (int, float)):
            data["scan_duration_sec"] = scan_duration
        return data

    # ---------------------------------------------------------------- process
    async def process(self, input_data: dict[str, Any]) -> BaseModel:
        """Run an OWASP Top 10 review and return a WebVulnReport."""
        if isinstance(input_data, BaseModel):
            input_data = input_data.model_dump()

        target_url = input_data.get("target_url")
        if not target_url:
            raise ValueError(
                "WebSecurityAgent.process requires 'target_url' in input_data."
            )

        scope = input_data.get("scope", "")
        auth = input_data.get("auth") or {}

        # Scope the sandbox network to the target host if not preconfigured.
        if self._sandbox is None:
            self._sandbox = SandboxConfig.for_web_security(
                target_hosts=[scope] if scope else [target_url]
            )

        self._audit.log_agent_call(
            self.role,
            f"web review target={target_url} scope={scope or 'n/a'} "
            f"auth={'yes' if auth else 'no'}",
        )

        prompt = (
            "아래 웹 애플리케이션을 OWASP Top 10 기준으로 점검하고 개선점을 보고하세요.\n\n"
            f"- target_url: {target_url}\n"
            f"- scope: {scope or '명시되지 않음 (target_url 범위로 한정)'}\n"
            f"- 인증 사용: {'예' if auth else '아니오'}\n\n"
            "승인된 범위 내에서만 점검하며, 각 발견의 위치/심각도/설명/재현 경로/"
            "개선 권고를 정리하세요. severity 는 "
            "critical|high|medium|low|info 중 하나입니다.\n\n"
            "다음 JSON 스키마에 정확히 맞춰 단일 JSON 객체로만 응답하세요:\n"
            "{\n"
            '  "target_url": str,\n'
            '  "scope": str,\n'
            '  "vulns": [\n'
            '     {"vuln_type": str, "url": str, "severity": str,\n'
            '      "description": str, "poc": str, "reproduction_path": str}\n'
            "  ],\n"
            '  "summary": str                   // 한국어 요약 및 우선 개선 권고\n'
            "}\n"
        )

        messages = [{"role": "user", "content": prompt}]
        start = time.monotonic()
        raw, tool_history = self._run_agentic_loop(messages)
        duration = time.monotonic() - start

        if not raw.strip():
            logger.warning(
                "Empty final text for target=%s; falling back to %d tool result(s).",
                target_url, len(tool_history),
            )
            data = self._data_from_tools(target_url, scope, tool_history)
        else:
            try:
                data = self._parse_json_response(raw)
            except (ValueError, json.JSONDecodeError) as exc:
                logger.warning(
                    "Failed to parse web-vuln JSON (%s); using tool-history fallback.",
                    exc,
                )
                data = self._data_from_tools(target_url, scope, tool_history)
        if not isinstance(data, dict):
            data = {}

        report = self._build_report(target_url, scope, duration, data)

        self._audit.log_message(
            source=self.role,
            target=AgentRole.ORCHESTRATOR,
            data_contract="WebVulnReport",
            detail=f"target={target_url} findings={len(report.vulns)}",
        )
        return report

    # --------------------------------------------------------------- helpers
    def _build_report(
        self,
        target_url: str,
        scope: str,
        duration: float,
        data: dict[str, Any],
    ) -> WebVulnReport:
        vulns: list[VulnFinding] = []
        for item in data.get("vulns") or []:
            if not isinstance(item, dict):
                continue
            payload = dict(item)
            payload["severity"] = self._coerce_severity(payload.get("severity"))
            payload.setdefault("url", target_url)
            try:
                vulns.append(VulnFinding(**payload))
            except ValidationError as exc:
                logger.debug("skip malformed VulnFinding: %s", exc)

        return WebVulnReport(
            target_url=data.get("target_url") or target_url,
            scope=data.get("scope") or scope,
            vulns=vulns,
            scan_duration_sec=round(data.get("scan_duration_sec", duration), 3),
            summary=data.get("summary", ""),
        )

    @staticmethod
    def _coerce_severity(value: Any) -> Severity:
        if isinstance(value, Severity):
            return value
        try:
            return Severity(str(value).strip().lower())
        except ValueError:
            return Severity.INFO
