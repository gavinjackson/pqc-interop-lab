import json
import unittest
from pathlib import Path

from pqc_check.report import build_report, validate_report
from tests.test_report import result


SCHEMA_PATH = Path(__file__).parents[1] / "schemas" / "result-summary.schema.json"


class SchemaTests(unittest.TestCase):
    def test_report_validates_against_versioned_json_schema(self):
        try:
            import jsonschema
        except ImportError as error:
            self.fail(f"jsonschema test dependency is required: {error}")
        schema = json.loads(SCHEMA_PATH.read_text())
        report = build_report([result()], "run-1", "2026-12-05T00:00:00Z")
        jsonschema.Draft202012Validator(schema).validate(report)
        self.assertEqual(schema["properties"]["schema_version"]["const"], "1.2")

    def test_schema_requires_and_validates_resumed_field(self):
        import jsonschema

        schema = json.loads(SCHEMA_PATH.read_text())
        report = build_report([result()], "run-1", "2026-12-05T00:00:00Z")
        jsonschema.Draft202012Validator(schema).validate(report)
        del report["results"][0]["resumed"]
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(schema).validate(report)

    def test_schema_rejects_result_missing_pcap_evidence_fields(self):
        import jsonschema

        schema = json.loads(SCHEMA_PATH.read_text())
        report = build_report([result()], "run-1", "2026-12-05T00:00:00Z")
        for field in ("pcap_path", "pcap_sha256", "traffic_bytes"):
            row_report = build_report([result()], "run-1", "2026-12-05T00:00:00Z")
            del row_report["results"][0][field]
            with self.assertRaises(jsonschema.ValidationError):
                jsonschema.Draft202012Validator(schema).validate(row_report)
        jsonschema.Draft202012Validator(schema).validate(report)

    def test_schema_rejects_result_without_negotiation_evidence_fields(self):
        import jsonschema

        schema = json.loads(SCHEMA_PATH.read_text())
        report = build_report([result()], "run-1", "2026-12-05T00:00:00Z")
        del report["results"][0]["key_exchange"]
        with self.assertRaises(jsonschema.ValidationError):
            jsonschema.Draft202012Validator(schema).validate(report)

    def test_cli_validation_rejects_schema_invalid_report(self):
        report = build_report([result()], "run-1", "2026-12-05T00:00:00Z")
        report["results"][0]["status"] = "MAYBE"
        with self.assertRaisesRegex(ValueError, "schema|status"):
            validate_report(report, SCHEMA_PATH)


if __name__ == "__main__":
    unittest.main()
