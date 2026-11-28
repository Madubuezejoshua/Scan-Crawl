import json
import unittest
from datetime import datetime, timezone

from findings import (
    Confidence,
    FindingCategory,
    Severity,
    ValidationStatus,
    create_finding,
)


def build_finding(**overrides):
    values = {
        "title": "CORS policy observation",
        "description": "A synthetic CORS response was observed.",
        "category": FindingCategory.CORS,
        "severity": Severity.MEDIUM,
        "confidence": Confidence.LOW,
        "cwe": "CWE-942",
        "affected_url": "https://example.test/api?token=do-not-store#fragment",
        "http_method": "get",
        "evidence": {"allow_origin": "https://untrusted.example"},
        "expected_behavior": "Only trusted origins receive access.",
        "observed_behavior": "The response reflected the synthetic origin.",
        "potential_impact": "Sensitive data exposure is possible but unverified.",
        "remediation": "Use an explicit origin allowlist.",
        "references": ("https://cwe.mitre.org/data/definitions/942.html",),
        "validation_status": ValidationStatus.UNVALIDATED,
    }
    values.update(overrides)
    return create_finding(**values)


class FindingModelTests(unittest.TestCase):
    def test_creation_separates_severity_and_confidence(self):
        finding = build_finding()

        self.assertEqual(finding.severity, Severity.MEDIUM)
        self.assertEqual(finding.confidence, Confidence.LOW)
        self.assertEqual(finding.category, FindingCategory.CORS)
        self.assertEqual(finding.cwe, "CWE-942")
        self.assertEqual(finding.validation_status, ValidationStatus.UNVALIDATED)

    def test_finding_id_is_stable_and_affected_url_query_is_removed(self):
        first = build_finding(
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc)
        )
        second = build_finding(
            timestamp=datetime(2026, 1, 2, tzinfo=timezone.utc)
        )

        self.assertEqual(first.finding_id, second.finding_id)
        self.assertEqual(first.affected_url, "https://example.test/api")
        self.assertNotIn("do-not-store", first.affected_url)

    def test_evidence_is_preserved_and_json_serializable(self):
        finding = build_finding()

        self.assertEqual(
            dict(finding.evidence),
            {"allow_origin": "https://untrusted.example"},
        )
        serialized = json.dumps(finding.to_dict())
        self.assertIn('"severity": "Medium"', serialized)
        self.assertIn('"confidence": "Low"', serialized)
        self.assertIn('"CWE-942"', serialized)
        self.assertIn('"validation_status": "unvalidated"', serialized)

    def test_evidence_mapping_cannot_be_mutated_after_creation(self):
        caller_evidence = {"allow_origin": "https://untrusted.example"}
        caller_refs = ["https://cwe.mitre.org/data/definitions/942.html"]
        finding = build_finding(evidence=caller_evidence, references=caller_refs)

        caller_evidence["allow_origin"] = "mutated"
        caller_refs.append("https://mutated.example")
        self.assertEqual(finding.evidence["allow_origin"], "https://untrusted.example")
        self.assertEqual(len(finding.references), 1)

        with self.assertRaises(TypeError):
            finding.evidence["allow_origin"] = "*"

        exported = finding.to_dict()
        exported["evidence"]["allow_origin"] = "changed"
        exported["references"].append("https://changed.example")
        self.assertEqual(finding.evidence["allow_origin"], "https://untrusted.example")
        self.assertEqual(len(finding.references), 1)

    def test_nested_mutable_evidence_values_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "evidence values"):
            build_finding(evidence={"nested": ["item"]})
        with self.assertRaisesRegex(ValueError, "evidence values"):
            build_finding(evidence={"nested": {"inner": "val"}})

    def test_severity_ranking_order(self):
        self.assertGreater(Severity.CRITICAL.rank(), Severity.HIGH.rank())
        self.assertGreater(Severity.HIGH.rank(), Severity.MEDIUM.rank())
        self.assertGreater(Severity.MEDIUM.rank(), Severity.LOW.rank())
        self.assertGreater(Severity.LOW.rank(), Severity.INFORMATIONAL.rank())

    def test_empty_or_incomplete_evidence_is_rejected(self):
        with self.assertRaisesRegex(ValueError, "non-empty mapping"):
            build_finding(evidence={})
        with self.assertRaisesRegex(ValueError, "evidence values"):
            build_finding(evidence={"allow_origin": ""})
        with self.assertRaisesRegex(ValueError, "observed_behavior"):
            build_finding(observed_behavior=" ")

    def test_invalid_cwe_and_untyped_classifications_are_rejected(self):
        with self.assertRaisesRegex(ValueError, "CWE-nnnn"):
            build_finding(cwe="942")
        with self.assertRaisesRegex(ValueError, "severity must be a Severity"):
            build_finding(severity="Medium")
        with self.assertRaisesRegex(ValueError, "confidence must be a Confidence"):
            build_finding(confidence="Low")


if __name__ == "__main__":
    unittest.main()
