from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from statistics import mean
from typing import Any, get_args

from ..schemas import Alert, FindingDisposition, IssueType, TriageReport
from ..workflow import AgenticSOCSystem


@dataclass(slots=True)
class EvaluationCase:
    case_id: str
    alert: dict[str, Any]
    expected_evidence_ids: list[str]
    expected_action_keywords: list[str]
    expected_tool_names: list[str]
    expected_finding_types: list[str]
    expected_dispositions: dict[str, str]
    minimum_confidence: dict[str, float]
    expected_report_status: str | None
    source_urls: list[str]


@dataclass(slots=True)
class EvaluationResult:
    case_id: str
    retrieval_recall: float
    tool_call_success_rate: float
    faithfulness_proxy: float
    expected_tool_coverage: float
    tool_selection_precision: float
    action_keyword_recall: float
    citation_validity: float
    finding_recall: float
    finding_precision: float
    report_status_accuracy: float
    threat_intel_provenance_validity: float
    grounding_violation_count: float
    source_urls: list[str]


class OfflineEvaluator:
    def __init__(self, system: AgenticSOCSystem, dataset_path: Path):
        self.system = system
        self.dataset_path = dataset_path

    def load_cases(self) -> list[EvaluationCase]:
        cases: list[EvaluationCase] = []
        for line in self.dataset_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            payload = json.loads(line)
            expected_finding_types = payload.get("expected_finding_types", [])
            expected_dispositions = payload.get("expected_dispositions", {})
            minimum_confidence = payload.get("minimum_confidence", {})
            self._validate_finding_expectations(
                payload.get("case_id", "<unknown>"),
                expected_finding_types,
                expected_dispositions,
                minimum_confidence,
            )
            cases.append(
                EvaluationCase(
                    case_id=payload["case_id"],
                    alert=payload["alert"],
                    expected_evidence_ids=payload.get("expected_evidence_ids", []),
                    expected_action_keywords=payload.get("expected_action_keywords", []),
                    expected_tool_names=payload.get("expected_tool_names", []),
                    expected_finding_types=expected_finding_types,
                    expected_dispositions=expected_dispositions,
                    minimum_confidence=minimum_confidence,
                    expected_report_status=payload.get("expected_report_status"),
                    source_urls=payload.get("source_urls", []),
                )
            )
        return cases

    @staticmethod
    def _validate_finding_expectations(
        case_id: str,
        expected_types: list[str],
        expected_dispositions: dict[str, str],
        minimum_confidence: dict[str, float],
    ) -> None:
        type_set = set(expected_types)
        if len(type_set) != len(expected_types):
            raise ValueError(f"{case_id}: expected_finding_types contains duplicates")
        allowed_types = set(get_args(IssueType))
        if not type_set.issubset(allowed_types):
            invalid = sorted(type_set.difference(allowed_types))
            raise ValueError(f"{case_id}: unsupported expected finding types: {invalid}")
        if set(expected_dispositions) != type_set:
            raise ValueError(
                f"{case_id}: expected_dispositions must cover every expected finding type"
            )
        if set(minimum_confidence) != type_set:
            raise ValueError(
                f"{case_id}: minimum_confidence must cover every expected finding type"
            )
        allowed_dispositions = set(get_args(FindingDisposition))
        if any(value not in allowed_dispositions for value in expected_dispositions.values()):
            raise ValueError(f"{case_id}: invalid expected finding disposition")
        if any(
            isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value <= 1
            for value in minimum_confidence.values()
        ):
            raise ValueError(f"{case_id}: minimum confidence must be between 0 and 1")

    def run_case(self, case: EvaluationCase) -> EvaluationResult:
        report = self.system.triage(Alert.model_validate(case.alert))
        retrieval_recall = self._retrieval_recall(case, report)
        tool_success = report.metrics.get("tool_call_success_rate", 0.0)
        faithfulness = self._faithfulness_proxy(case, report)
        return EvaluationResult(
            case_id=case.case_id,
            retrieval_recall=retrieval_recall,
            tool_call_success_rate=tool_success,
            faithfulness_proxy=faithfulness,
            expected_tool_coverage=self._expected_tool_coverage(case, report),
            tool_selection_precision=self._tool_selection_precision(case, report),
            action_keyword_recall=self._action_keyword_recall(case, report),
            citation_validity=self._citation_validity(case, report),
            finding_recall=self._finding_recall(case, report),
            finding_precision=self._finding_precision(case, report),
            report_status_accuracy=(
                1.0
                if case.expected_report_status is None
                or report.status == case.expected_report_status
                else 0.0
            ),
            threat_intel_provenance_validity=report.metrics.get(
                "threat_intel_provenance_validity", 0.0
            ),
            grounding_violation_count=report.metrics.get("grounding_violation_count", 0.0),
            source_urls=case.source_urls,
        )

    def evaluate(self) -> dict[str, Any]:
        cases = self.load_cases()
        results = [self.run_case(case) for case in cases]
        metrics = {
            "retrieval_recall": mean(item.retrieval_recall for item in results)
            if results
            else 0.0,
            "tool_call_success_rate": mean(item.tool_call_success_rate for item in results)
            if results
            else 0.0,
            "faithfulness_proxy": mean(item.faithfulness_proxy for item in results)
            if results
            else 0.0,
            "expected_tool_coverage": mean(item.expected_tool_coverage for item in results)
            if results
            else 0.0,
            "tool_selection_precision": mean(
                item.tool_selection_precision for item in results
            )
            if results
            else 0.0,
            "action_keyword_recall": mean(item.action_keyword_recall for item in results)
            if results
            else 0.0,
            "citation_validity": mean(item.citation_validity for item in results)
            if results
            else 0.0,
            "finding_recall": mean(item.finding_recall for item in results)
            if results
            else 0.0,
            "finding_precision": mean(item.finding_precision for item in results)
            if results
            else 0.0,
            "report_status_accuracy": mean(item.report_status_accuracy for item in results)
            if results
            else 0.0,
            "threat_intel_provenance_validity": mean(
                item.threat_intel_provenance_validity for item in results
            )
            if results
            else 0.0,
            "grounding_violation_count": sum(
                item.grounding_violation_count for item in results
            ),
        }
        thresholds = {
            "retrieval_recall": 0.8,
            "tool_call_success_rate": 1.0,
            "faithfulness_proxy": 0.9,
            "expected_tool_coverage": 1.0,
            "tool_selection_precision": 1.0,
            "action_keyword_recall": 0.8,
            "citation_validity": 1.0,
            "finding_recall": 1.0,
            "finding_precision": 1.0,
            "report_status_accuracy": 1.0,
            "threat_intel_provenance_validity": 1.0,
        }
        maximums = {"grounding_violation_count": 0.0}
        return {
            "dataset": str(self.dataset_path),
            "case_count": len(results),
            "metrics": metrics,
            "thresholds": thresholds,
            "maximums": maximums,
            "passed": bool(results)
            and all(metrics[name] >= threshold for name, threshold in thresholds.items())
            and all(metrics[name] <= maximum for name, maximum in maximums.items()),
            "cases": [asdict(item) for item in results],
        }

    def _retrieval_recall(self, case: EvaluationCase, report: TriageReport) -> float:
        if not case.expected_evidence_ids:
            return 1.0
        found = {item.evidence_id for item in report.evidence}
        return len(found.intersection(case.expected_evidence_ids)) / len(case.expected_evidence_ids)

    def _faithfulness_proxy(self, case: EvaluationCase, report: TriageReport) -> float:
        citation_validity = self._citation_validity(case, report)
        expects_confirmation = any(
            case.expected_dispositions.get(issue_type) == "confirmed"
            for issue_type in case.expected_finding_types
        )
        has_expected_confirmation = any(
            self._finding_matches(case, finding)
            and finding.disposition == "confirmed"
            for finding in report.findings
        )
        grounded = report.metrics.get("grounded_confirmed_rate", 0.0)
        if expects_confirmation and not has_expected_confirmation:
            grounded = 0.0
        return mean([citation_validity, grounded])

    def _expected_tool_coverage(self, case: EvaluationCase, report: TriageReport) -> float:
        if not case.expected_tool_names:
            return 1.0
        called = {item.tool_name for item in report.tool_observations if item.ok}
        return len(called.intersection(case.expected_tool_names)) / len(case.expected_tool_names)

    def _action_keyword_recall(self, case: EvaluationCase, report: TriageReport) -> float:
        if not case.expected_action_keywords:
            return 1.0
        action_text = " ".join(report.recommended_actions).lower()
        hits = sum(1 for keyword in case.expected_action_keywords if keyword.lower() in action_text)
        return hits / len(case.expected_action_keywords)

    def _tool_selection_precision(self, case: EvaluationCase, report: TriageReport) -> float:
        expected = set(case.expected_tool_names)
        called = {item.tool_name for item in report.tool_observations if item.ok}
        if not called:
            return 1.0 if not expected else 0.0
        return len(called.intersection(expected)) / len(called)

    def _citation_validity(self, case: EvaluationCase, report: TriageReport) -> float:
        valid = {item.evidence_id for item in report.evidence}
        citations = [
            evidence_id for finding in report.findings for evidence_id in finding.evidence_ids
        ]
        if not citations:
            expects_confirmation = any(
                case.expected_dispositions.get(issue_type) == "confirmed"
                for issue_type in case.expected_finding_types
            )
            return 0.0 if expects_confirmation else 1.0
        return sum(1 for evidence_id in citations if evidence_id in valid) / len(citations)

    def _finding_recall(self, case: EvaluationCase, report: TriageReport) -> float:
        if not case.expected_finding_types:
            return 1.0
        matched = {
            finding.issue_type
            for finding in report.findings
            if self._finding_matches(case, finding)
        }
        return len(matched.intersection(case.expected_finding_types)) / len(
            set(case.expected_finding_types)
        )

    def _finding_precision(self, case: EvaluationCase, report: TriageReport) -> float:
        found = report.findings
        if not found:
            expected = set(case.expected_finding_types)
            return 1.0 if not expected else 0.0
        return sum(1 for finding in found if self._finding_matches(case, finding)) / len(found)

    def _finding_matches(self, case: EvaluationCase, finding: Any) -> bool:
        if finding.issue_type not in case.expected_finding_types:
            return False
        expected_disposition = case.expected_dispositions.get(finding.issue_type)
        if expected_disposition and finding.disposition != expected_disposition:
            return False
        minimum_confidence = case.minimum_confidence.get(finding.issue_type, 0.0)
        return finding.confidence >= minimum_confidence
