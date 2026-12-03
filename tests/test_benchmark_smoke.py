import json
from pathlib import Path
import runpy
import subprocess
import sys
from types import SimpleNamespace

import pytest
from pydantic import SecretStr

from rsa_auditor.auditor.gpt_auditor import audit_findings
from rsa_auditor.config import Settings
from rsa_auditor.models import RawFinding

_ROOT = Path(__file__).resolve().parents[1]
_SCRIPT = _ROOT / "benchmarks" / "run_benchmark.py"
_SOCKET_GUARD = """
import os
import runpy
import sys

def reject_network(event, args):
    if event in {"socket.connect", "socket.getaddrinfo"}:
        os._exit(97)

sys.addaudithook(reject_network)
os.environ["OPENAI_API_KEY"] = "synthetic-key-for-offline-test"
os.environ["RSA_AUDITOR_API_MODE"] = "offline-test-would-reject-this"
if sys.argv[2] == "fallback":
    sys.modules["tree_sitter"] = None
sys.argv = [sys.argv[1], *sys.argv[3:]]
runpy.run_path(sys.argv[0], run_name="__main__")
"""


@pytest.mark.parametrize("parser_mode", ["default", "fallback"])
def test_benchmark_command_defaults_to_offline_with_independent_ground_truth(parser_mode):
    finished = subprocess.run(
        [sys.executable, "-c", _SOCKET_GUARD, str(_SCRIPT), parser_mode, "--json"],
        cwd=_ROOT, capture_output=True, text=True, check=True, timeout=90,
    )
    report = json.loads(finished.stdout)
    scores = report["offline"]
    assert "llm" not in report
    assert report["positive_labels"] >= 25
    assert report["negative_labels"] >= 15
    assert report["files_scanned"] == report["corpus_files"]
    assert report["corpus_lines"] > report["files_scanned"]
    assert report["cbom_valid"] and report["cbom_components"] > 0
    assert report["raw_findings"] >= scores["true_positives"] + scores["false_positives"]
    assert report["parser_modes"]["x509"] == 1
    if parser_mode == "fallback":
        assert report["parser_modes"]["regex_fallback"] > 0
        assert "tree_sitter" not in report["parser_modes"]
    assert scores["mode"] == "Deterministic" and scores["request_count"] == 0
    assert scores["true_positives"] > 0
    assert scores["false_negatives"] == len(scores["misses"])
    assert scores["false_positives"] == len(scores["unexpected"])
    assert scores["true_positives"] + scores["false_negatives"] == report["positive_labels"]
    assert scores["negative_false_alarms"] == len(scores["false_alarms"])
    assert scores["false_positive_rate"] == pytest.approx(
        scores["negative_false_alarms"] / report["negative_labels"]
    )
    precision = scores["true_positives"] / (scores["true_positives"] + scores["false_positives"])
    recall = scores["true_positives"] / report["positive_labels"]
    assert scores["precision"] == pytest.approx(precision)
    assert scores["recall"] == pytest.approx(recall)
    assert scores["f1"] == pytest.approx(2 * precision * recall / (precision + recall))
    assert scores["actions"]["ProtocolLockedManualReview"]["total"] >= 1
    assert scores["actions"]["RemovePinning"]["total"] >= 1
    assert scores["actions"]["IgnoreTestOrMock"] == {"correct": 1, "total": 1}
    assert scores["role_accuracy"] == pytest.approx(1 - len(scores["wrong_roles"]) / report["positive_labels"])
    assert scores["ms_per_file"] == pytest.approx(scores["scan_and_audit_ms"] / report["corpus_files"])
    assert scores["ms_per_10000_lines"] == pytest.approx(
        scores["scan_and_audit_ms"] * 10000 / report["corpus_lines"]
    )


class _ChatClient:
    def __init__(self):
        self.calls = []
        self.chat = SimpleNamespace(completions=SimpleNamespace(create=self.create))

    def create(self, *, model, messages, **options):
        data = json.loads(messages[-1]["content"])
        self.calls.append((model, data))

        def decision(evidence):
            return {
                "finding_id": evidence["finding_id"],
                "is_false_positive": False,
                "crypto_role": "unknown",
                "protocol_boundary": "unknown",
                "recommended_action": "AddCryptoAgility",
            }

        if len(self.calls) == 1:
            content = ""
        elif isinstance(data, list):
            content = json.dumps({"findings": [decision(item) for item in data]})
        else:
            content = json.dumps(decision(data))
        choice = SimpleNamespace(finish_reason="stop", message=SimpleNamespace(content=content, refusal=None))
        return SimpleNamespace(choices=[choice])

    def close(self):
        pass


def test_benchmark_llm_compares_same_corpus_and_counts_repair(monkeypatch, capsys):
    bench = runpy.run_path(str(_SCRIPT))
    client = _ChatClient()

    def open_client(**options):
        assert options["max_retries"] == 0
        return client

    monkeypatch.setitem(sys.modules, "openai", SimpleNamespace(OpenAI=open_client))
    monkeypatch.setenv("OPENAI_API_KEY", "synthetic-key-for-mock")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://model.example.test/v1")
    monkeypatch.setenv("RSA_AUDITOR_API_MODE", "chat_completions")
    monkeypatch.setenv("RSA_AUDITOR_API_TIMEOUT", "10")

    report = bench["run_benchmark"](with_llm=True)
    offline, assisted = report["offline"], report["llm"]
    assert offline["request_count"] == 0
    assert assisted["mode"] == "LLM-Audited"
    assert assisted["request_count"] == len(client.calls) > 2
    assert client.calls[0] == client.calls[1]
    assert all(offline[key] == assisted[key] for key in ("true_positives", "false_negatives", "false_positives"))
    assert isinstance(assisted["classification_changes"], list)
    bench["_print_report"](report)
    comparison = capsys.readouterr().out
    assert "| Metric | Offline | LLM-assisted | Change |" in comparison
    assert "| Role accuracy |" in comparison and "| Action accuracy |" in comparison
    assert f"| Provider request attempts | 0 | {len(client.calls)} |" in comparison
    assert " pp |" in comparison


def test_model_request_observer_counts_repairs_and_skips_cache_hits(tmp_path):
    client = _ChatClient()
    requests = []
    settings = Settings(
        openai_api_key=SecretStr("synthetic-key-for-mock"),
        api_mode="chat_completions",
    )
    raw = RawFinding.from_evidence(
        scanner="python_ast", language="python", file_path="production.py",
        start_line=1, end_line=1, symbol_name="rsa.generate_private_key", asset_type="algorithm",
        algorithm="RSA-2048", usage_hint="key_generation", confidence="high",
        code_snippet="rsa.generate_private_key(public_exponent=65537, key_size=2048)",
        enclosing_context="", is_test_path=False, library="cryptography",
    )

    def audit():
        return audit_findings(
            [raw], settings, use_llm=True, client=client, cache_dir=tmp_path,
            on_request=lambda: requests.append("attempt"),
        )

    assert audit().mode == "LLM-Audited"
    assert len(requests) == len(client.calls) == 2
    assert audit().mode == "LLM-Audited"
    assert len(requests) == len(client.calls) == 2
