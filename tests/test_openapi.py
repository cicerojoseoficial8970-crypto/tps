import re
import unittest
from pathlib import Path

SPEC = Path(__file__).resolve().parents[1] / "docs" / "openapi.yaml"

EXPECTED_PATHS = {
    "/health",
    "/v1/scope",
    "/v1/scope/{target}",
    "/v1/audits/device",
    "/v1/netinfo",
    "/v1/discover",
    "/v1/scans",
    "/v1/web-audits",
    "/v1/dns-audits",
    "/v1/tls-audits",
    "/v1/whois",
    "/v1/cves",
    "/v1/assistant",
    "/v1/tools",
    "/v1/connectors",
    "/v1/connectors/{id}",
    "/v1/connectors/{id}/enable",
    "/v1/connectors/{id}/disable",
    "/v1/connectors/{id}/mcp",
    "/v1/connectors/{id}/notify",
    "/v1/runs",
    "/v1/runs/{id}",
    "/v1/runs/{id}/report",
    "/v1/runs/{id}/findings",
}


class OpenApiSpecTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = SPEC.read_text(encoding="utf-8")
        cls.lines = cls.text.splitlines()

    def test_openapi_version(self):
        self.assertTrue(self.text.startswith("openapi: 3.1.0\n"))

    def test_no_tabs(self):
        self.assertNotIn("\t", self.text)

    def test_servers_and_security(self):
        self.assertIn("http://127.0.0.1:8787", self.text)
        self.assertIn("bearerAuth", self.text)
        self.assertIn("security:\n  - bearerAuth: []", self.text)

    def test_all_expected_paths(self):
        declared = {
            match.group(1)
            for line in self.lines
            if (match := re.match(r"^  (/\S*):\s*$", line))
        }
        self.assertEqual(EXPECTED_PATHS - declared, set())

    def test_connector_paths_cover_the_cli(self):
        for action in ("enable", "disable", "mcp", "notify"):
            self.assertIn(f"/v1/connectors/{{id}}/{action}", self.text)

    def test_operation_ids_are_unique(self):
        operation_ids = re.findall(r"^\s+operationId: (\w+)$", self.text, re.MULTILINE)
        self.assertGreaterEqual(len(operation_ids), len(EXPECTED_PATHS))
        self.assertEqual(len(operation_ids), len(set(operation_ids)))

    def test_all_refs_resolve(self):
        refs = set(re.findall(r'\$ref: "#/components/([a-z]+)/([A-Za-z0-9_]+)"', self.text))
        self.assertTrue(refs)
        for section, name in refs:
            self.assertIn(f"\n  {section}:\n", self.text, f"secao ausente: {section}")
            self.assertRegex(
                self.text,
                rf"\n    {re.escape(name)}:\n",
                f"referencia nao resolvida: {section}/{name}",
            )

    def test_scope_policy_is_documented(self):
        self.assertIn("x-tps-scope-policy:", self.text)
        self.assertIn("192.168.0.0/16", self.text)
        self.assertIn("max_discovery_prefix_ipv4: 24", self.text)


if __name__ == "__main__":
    unittest.main()
