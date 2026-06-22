from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from statistics import mean
from typing import Any

from ..schemas import Alert, TriageReport
from ..workflow import AgenticSOCSystem


@dataclass(slots=True)
class EvaluationCase:
    case_id: str
    alert: dict[str, Any]
    expected_evidence_ids: list[str]
    expected_action_keywords: list[str]
    expected_tool_names: list[str]


@dataclass(slots=True)
class EvaluationResult:
    case_id: str
    retrieval_recall: float
    tool_call_success_rate: float
    faithfulness_proxy: float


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
            cases.append(
                EvaluationCase(
                    case_id=payload["case_id"],
                    alert=payload["alert"],
                    expected_evidence_ids=payload.get("expected_evidence_ids", []),
                    expected_action_keywords=payload.get("expected_action_keywords", []),
                    expected_tool_names=payload.get("expected_tool_names", []),
                )
            )
        return cases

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
        )

    def evaluate(self) -> dict[str, Any]:
        cases = self.load_cases()
        results = [self.run_case(case) for case in cases]
        return {
            "dataset": str(self.dataset_path),
            "case_count": len(results),
            "metrics": {
                "retrieval_recall": mean(item.retrieval_recall for item in results)
                if results
                else 0.0,
                "tool_call_success_rate": mean(item.tool_call_success_rate for item in results)
                if results
                else 0.0,
                "faithfulness_proxy": mean(item.faithfulness_proxy for item in results)
                if results
                else 0.0,
            },
            "cases": [asdict(item) for item in results],
        }

    def _retrieval_recall(self, case: EvaluationCase, report: TriageReport) -> float:
        if not case.expected_evidence_ids:
            return 1.0
        found = {item.evidence_id for item in report.evidence}
        return len(found.intersection(case.expected_evidence_ids)) / len(case.expected_evidence_ids)

    def _faithfulness_proxy(self, case: EvaluationCase, report: TriageReport) -> float:
        if not report.evidence:
            return 0.0
        evidence_text = " ".join(item.excerpt.lower() for item in report.evidence)
        report_text = " ".join(
            [report.summary.lower(), " ".join(report.recommended_actions).lower()]
        )
        if not report_text:
            return 0.0
        hits = sum(1 for token in set(report_text.split()) if token in evidence_text)
        return hits / max(1, len(set(report_text.split())))
