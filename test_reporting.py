import unittest

from findings import (
    Confidence,
    FindingCategory,
    Severity,
    ValidationStatus,
    create_finding,
)
from reporting import (
    SCANNER_VERSION,
    build_json_report,
    build_markdown_report,
    build_sarif_report,
    build_scan_summary,
    format_txt_footer,
    format_txt_header,
    sort_findings,
)


def make_sample_finding(title: str, severity: Severity, cwe=None):
    return create_finding(
        title=title,
        description=f"Description for {title}.",
        category=FindingCategory.CONFIGURATION,
        severity=severity,
        confidence=Confidence.HIGH,
        cwe=cwe,
        affected_url="https://example.test/",
        http_method="GET",
        evidence={"header": "X-Example"},
        expected_behavior="Expected configuration.",
        observed_behavior="Observed configuration.",
        potential_impact="Potential impact.",
        remediation="Apply recommended setting.",
        validation_status=ValidationStatus.OBSERVED,
    )


class ReportingTests(unittest.TestCase):
    def test_sort_findings_and_summary_counts(self):
        low = make_sample_finding("Low issue", Severity.LOW, cwe="CWE-693")
        high = make_sample_finding("High issue", Severity.HIGH, cwe="CWE-295")
        info = make_sample_finding("Info issue", Severity.INFORMATIONAL)

        ordered = sort_findings([low, info, high])
        self.assertEqual([item.severity for item in ordered], [Severity.HIGH, Severity.LOW, Severity.INFORMATIONAL])

        summary = build_scan_summary(
            structured_findings=ordered,
            errors=["minor error"],
            http_requests=5,
            active_checks_enabled=False,
            resolved_addresses={"93.184.216.34"},
            duration_seconds=1.2345,
            authorization_ref="CHG-1001",
            assessor="appsec",
            check_statuses={"headers": "completed", "tls": "skipped (http)"},
            omitted_findings_count=3,
        )
        self.assertEqual(summary["total_findings"], 3)
        self.assertEqual(summary["highest_severity"], "High")
        self.assertEqual(summary["severity_counts"]["High"], 1)
        self.assertEqual(summary["category_counts"]["configuration"], 3)
        self.assertEqual(summary["unique_cwes"], ["CWE-295", "CWE-693"])
        self.assertEqual(summary["authorization_ref"], "CHG-1001")
        self.assertTrue(summary["findings_truncated"])
        self.assertEqual(summary["omitted_findings_count"], 3)
        self.assertEqual(summary["checks"]["tls"], "skipped (http)")

    def test_sarif_and_markdown_and_json_reports(self):
        high = make_sample_finding("Expired certificate", Severity.HIGH, cwe="CWE-295")
        medium = make_sample_finding("CORS reflection", Severity.MEDIUM, cwe="CWE-942")
        info = make_sample_finding("Server banner", Severity.INFORMATIONAL)
        findings = [info, medium, high]
        summary = build_scan_summary(
            structured_findings=findings,
            errors=[],
            http_requests=3,
            active_checks_enabled=False,
            resolved_addresses={"93.184.216.34"},
        )

        sarif = build_sarif_report(
            target="https://example.test",
            structured_findings=findings,
            summary=summary,
        )
        self.assertEqual(sarif["version"], "2.1.0")
        run = sarif["runs"][0]
        self.assertEqual(run["tool"]["driver"]["version"], SCANNER_VERSION)
        self.assertEqual([r["level"] for r in run["results"]], ["error", "warning", "note"])
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 3)

        md = build_markdown_report(
            target="https://example.test",
            structured_findings=findings,
            report_errors=[],
            summary=summary,
        )
        self.assertIn("# Pentestee Security Assessment Report", md)
        self.assertIn("CWE-295", md)
        self.assertIn("Expired certificate", md)

        payload = build_json_report(
            target="https://example.test",
            report_findings=["legacy"],
            structured_findings=findings,
            report_errors=[],
            summary=summary,
            max_http_requests=40,
            max_scan_seconds=600,
        )
        self.assertEqual(payload["scanner_version"], SCANNER_VERSION)
        self.assertIn("+00:00", payload["generated_at"])
        self.assertEqual(payload["structured_findings"][0]["severity"], "High")

    def test_coverage_metrics_and_scan_limitations_render_in_reports(self):
        finding = make_sample_finding("Exposed OpenAPI spec", Severity.INFORMATIONAL)
        summary = build_scan_summary(
            structured_findings=[finding],
            errors=[],
            http_requests=14,
            active_checks_enabled=False,
            coverage={
                "pages_discovered_count": 5,
                "pages_discovered": ["https://example.test/", "https://example.test/about"],
                "pages_inspected_count": 3,
                "pages_inspected": ["https://example.test/", "https://example.test/about"],
                "resources_discovered_count": 7,
                "forms_discovered_count": 2,
                "js_files_analyzed_count": 2,
                "js_files_analyzed": ["https://example.test/app.js"],
                "inline_scripts_analyzed_count": 1,
                "source_maps_analyzed_count": 1,
                "api_specs_discovered_count": 1,
                "api_specs_discovered": ["https://example.test/openapi.json"],
                "api_routes_discovered_count": 4,
                "crawl_limits_reached": ["page limit (3) reached"],
                "skipped_external_urls_count": 2,
            },
            scan_limitations=[
                "Forms were discovered passively and never submitted.",
                "Discovered API endpoints were parsed statically without invocation.",
            ],
        )
        self.assertEqual(summary["coverage"]["pages_inspected_count"], 3)
        self.assertEqual(summary["coverage"]["api_routes_discovered_count"], 4)
        self.assertIn("page limit (3) reached", summary["coverage"]["crawl_limits_reached"])

        md = build_markdown_report(
            target="https://example.test",
            structured_findings=[finding],
            report_errors=[],
            summary=summary,
        )
        self.assertIn("## Scan Coverage & Discovery Summary", md)
        self.assertIn("page limit (3) reached", md)
        self.assertIn("## Scan Limitations", md)
        self.assertIn("never submitted", md)

        sarif = build_sarif_report(
            target="https://example.test",
            structured_findings=[finding],
            summary=summary,
        )
        run_summary = sarif["runs"][0]["invocations"][0]["properties"]["summary"]
        self.assertEqual(run_summary["coverage"]["js_files_analyzed_count"], 2)
        self.assertEqual(len(run_summary["scan_limitations"]), 2)

    def test_sarif_2_1_0_structural_conformance_and_four_format_consistency(self):
        high = make_sample_finding("Expired certificate", Severity.HIGH, cwe="CWE-295")
        medium = make_sample_finding("Cleartext password form", Severity.MEDIUM, cwe="CWE-319")
        low = make_sample_finding("Missing CSP header", Severity.LOW)
        findings = [low, high, medium]
        summary = build_scan_summary(
            structured_findings=findings,
            errors=["Transient timeout on /slow"],
            http_requests=12,
            active_checks_enabled=False,
            resolved_addresses={"93.184.216.34"},
            duration_seconds=2.5,
            check_statuses={"headers": "completed", "tls": "completed"},
            coverage={
                "pages_discovered_count": 2,
                "pages_inspected_count": 2,
                "forms_discovered_count": 1,
            },
            scan_limitations=["Forms were not submitted."],
        )

        sarif = build_sarif_report(
            target="https://example.test",
            structured_findings=findings,
            summary=summary,
        )
        # Validate strict OASIS SARIF 2.1.0 structural invariants
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(sarif["$schema"].endswith("sarif-schema-2.1.0.json"))
        self.assertIsInstance(sarif["runs"], list)
        self.assertEqual(len(sarif["runs"]), 1)
        run = sarif["runs"][0]
        driver = run["tool"]["driver"]
        self.assertEqual(driver["name"], "Pentestee")
        self.assertEqual(driver["version"], SCANNER_VERSION)
        self.assertEqual(driver["semanticVersion"], SCANNER_VERSION)
        rules = driver["rules"]
        rule_ids = [r["id"] for r in rules]
        self.assertEqual(len(rule_ids), len(set(rule_ids)))
        valid_levels = {"none", "note", "warning", "error"}
        for rule in rules:
            self.assertTrue(rule["shortDescription"]["text"])
            self.assertTrue(rule["fullDescription"]["text"])
            self.assertTrue(rule["help"]["text"])
            self.assertIn(rule["defaultConfiguration"]["level"], valid_levels)

        self.assertIsInstance(run["invocations"][0]["executionSuccessful"], bool)
        self.assertTrue(run["invocations"][0]["executionSuccessful"])
        self.assertEqual(len(run["results"]), len(findings))
        for res in run["results"]:
            self.assertIn(res["level"], valid_levels)
            idx = res["ruleIndex"]
            self.assertEqual(rules[idx]["id"], res["ruleId"])
            self.assertTrue(res["message"]["text"])
            self.assertTrue(res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"])
            self.assertTrue(res["partialFingerprints"]["findingId"].startswith("FND-"))

        json_doc = build_json_report(
            target="https://example.test",
            report_findings=["Legacy 1", "Legacy 2"],
            structured_findings=findings,
            report_errors=["Transient timeout on /slow"],
            summary=summary,
            max_http_requests=40,
            max_scan_seconds=600,
        )
        md_doc = build_markdown_report(
            target="https://example.test",
            structured_findings=findings,
            report_errors=["Transient timeout on /slow"],
            summary=summary,
        )
        txt_doc = format_txt_header(
            target="https://example.test",
            active_checks_enabled=False,
            allow_private=False,
            resolved_addresses={"93.184.216.34"},
        ) + format_txt_footer(
            report_findings=["Legacy 1", "Legacy 2"],
            structured_findings=findings,
            report_errors=["Transient timeout on /slow"],
            summary=summary,
        )

        # Cross-format consistency check across all 4 formats
        self.assertEqual(json_doc["summary"]["total_findings"], 3)
        self.assertEqual(len(json_doc["structured_findings"]), 3)
        self.assertEqual(len(sarif["runs"][0]["results"]), 3)
        for item in findings:
            self.assertIn(item.finding_id, md_doc)
            self.assertIn(item.finding_id, txt_doc)
            self.assertIn(item.title, md_doc)
            self.assertIn(item.title, txt_doc)
        self.assertIn("Transient timeout on /slow", md_doc)
        self.assertIn("Transient timeout on /slow", txt_doc)


if __name__ == "__main__":
    unittest.main()
