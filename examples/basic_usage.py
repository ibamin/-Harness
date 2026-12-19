"""Basic usage examples for the MSS MDR Harness.

Requires ANTHROPIC_API_KEY environment variable to be set.
"""

import asyncio

from src.config import HarnessConfig
from src.harness import MDRHarness
from src.models.contracts import BehaviorReport, ProcessInfo, FileAction, NetworkActivity, RegistryAction


async def example_behavior_analysis():
    """Analyze a sample's behavior and generate detection rules."""
    harness = MDRHarness()

    # 1. Behavior analysis
    report = await harness.analyze_behavior(
        sample_hash="sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        att_ck_ids=["T1059.001", "T1547.001"],
    )
    print(f"Behavior Report: {report.summary}")
    print(f"ATT&CK IDs: {report.att_ck_ids}")
    print(f"Processes observed: {len(report.processes)}")

    # 2. Generate detection rule (with feedback loop if test samples provided)
    rule = await harness.generate_detection_rule(
        behavior_report=report,
        test_samples=["sample_001", "sample_002", "sample_003"],
    )
    print(f"\nDetection Rule: {rule.rule_id}")
    print(f"Format: {rule.format}")
    print(f"Confidence: {rule.confidence}")
    print(f"FP Rate: {rule.fp_rate}")
    print(f"Rule Body:\n{rule.rule_body}")

    # 3. Export audit log
    log = harness.export_audit_log()
    print(f"\nAudit log entries: {log[:200]}...")


async def example_binary_analysis():
    """Analyze a binary with the reverser and security dev agents."""
    harness = MDRHarness()

    report = await harness.analyze_binary(
        binary_path="/samples/suspicious.bin",
        purpose="Identify obfuscation and C2 logic",
    )
    print(f"Reverse Report: {report.summary}")
    print(f"Suspicious patterns: {report.suspicious_logic}")
    print(f"Functions mapped: {len(report.func_map)}")


async def example_full_pipeline():
    """Run the full analysis pipeline."""
    config = HarnessConfig()
    config.require_human_approval = False
    harness = MDRHarness(config=config)

    result = await harness.run_full_pipeline({
        "task_type": "behavior_analysis",
        "sample_hash": "sha256:abc123",
        "att_ck_ids": ["T1059.001"],
    })
    print(f"Pipeline Result: {result.status}")
    print(f"Detection Rules: {len(result.detection_rules)}")
    print(f"Summary: {result.summary}")


if __name__ == "__main__":
    print("=" * 60)
    print("MSS MDR Harness - Basic Usage Example")
    print("=" * 60)
    print("\nNote: Requires ANTHROPIC_API_KEY to be set.")
    print("These examples demonstrate the API surface.\n")

    # Uncomment to run (requires API key):
    # asyncio.run(example_behavior_analysis())
    # asyncio.run(example_binary_analysis())
    # asyncio.run(example_full_pipeline())
