from pathlib import Path

from agentic_soc.data_access import load_evidence_docs
from agentic_soc.rag import HybridRetriever

DATA_DIR = Path(__file__).resolve().parents[1] / "src" / "agentic_soc" / "data"


def test_hybrid_retriever_returns_relevant_sop() -> None:
    retriever = HybridRetriever.from_evidence(load_evidence_docs(DATA_DIR / "knowledge"))

    results = retriever.search("failed login MFA credential stuffing auth gateway", limit=3)

    assert results
    assert results[0].evidence_id == "SOP_CREDENTIAL_STUFFING"
    assert results[0].score > 0


def test_hybrid_retriever_abstains_on_unrelated_query() -> None:
    retriever = HybridRetriever.from_evidence(load_evidence_docs(DATA_DIR / "knowledge"))

    results = retriever.search("quarterly payroll printer maintenance", limit=3)

    assert results == []
