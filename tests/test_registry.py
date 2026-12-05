import unittest
from datetime import timezone

from tps import assistant, cli, registry
from tps.tools import dnsaudit, tlsaudit
from tps.tools import whois_lookup


class RegistryTests(unittest.TestCase):
    def test_catalog_is_valid(self):
        self.assertGreater(len(registry.TOOLS), 50)
        for key, spec in registry.TOOLS.items():
            self.assertEqual(key, spec.key)
            self.assertIn(spec.risk, registry.RISK_LEVELS)
            self.assertIn(spec.category, registry.CATEGORIES)
            self.assertTrue(spec.description)

    def test_groups_only_reference_known_tools(self):
        for group, keys in registry.GROUPS.items():
            for key in keys:
                self.assertIn(key, registry.TOOLS, f"grupo {group} aponta para {key}")

    def test_install_commands_are_unique(self):
        specs, unknown = registry.resolve(["base"])
        self.assertEqual(unknown, [])
        commands = registry.install_commands(specs)
        self.assertEqual(len(commands), len(set(commands)))

    def test_unknown_selector(self):
        specs, unknown = registry.resolve(["nao-existe"])
        self.assertEqual(specs, [])
        self.assertEqual(unknown, ["nao-existe"])

    def test_summary_counts(self):
        data = registry.summary()
        self.assertEqual(data["total"], len(registry.TOOLS))
        self.assertEqual(data["installed"] + data["missing"], data["total"])


class DnsAnalysisTests(unittest.TestCase):
    def _records(self, **overrides):
        base = {
            "A": {"answers": ["203.0.113.10"]},
            "AAAA": {"answers": []},
            "MX": {"answers": ["10 mail.exemplo.test."]},
            "NS": {"answers": ["ns1.exemplo.test.", "ns2.exemplo.test."]},
            "SOA": {"answers": ["ns1.exemplo.test. hostmaster.exemplo.test. 1 2 3 4 5"]},
            "TXT": {"answers": []},
            "DMARC": {"answers": []},
            "CAA": {"answers": []},
            "DS": {"answers": []},
            "DNSKEY": {"answers": []},
            "wildcard": {"answers": []},
        }
        base.update(overrides)
        return base

    def _titles(self, findings):
        return {finding.title for finding in findings}

    def test_missing_email_controls(self):
        findings = dnsaudit.analyze("exemplo.test", self._records())
        titles = self._titles(findings)
        self.assertIn("SPF ausente com dominio de e-mail ativo", titles)
        self.assertIn("DMARC ausente", titles)
        self.assertIn("CAA ausente", titles)
        self.assertIn("DNSSEC nao configurado", titles)

    def test_null_mx_is_not_email_domain(self):
        findings = dnsaudit.analyze("exemplo.test", self._records(MX={"answers": ["0 ."]}))
        titles = self._titles(findings)
        self.assertIn("Null MX: dominio nao recebe e-mail", titles)
        self.assertNotIn("SPF ausente com dominio de e-mail ativo", titles)

    def test_permissive_spf(self):
        findings = dnsaudit.analyze(
            "exemplo.test",
            self._records(TXT={"answers": ["v=spf1 +all"]}),
        )
        spf = [f for f in findings if "SPF permissivo" in f.title]
        self.assertEqual(len(spf), 1)
        self.assertEqual(spf[0].severity, "high")

    def test_dmarc_monitoring(self):
        findings = dnsaudit.analyze(
            "exemplo.test",
            self._records(DMARC={"answers": ["v=DMARC1; p=none"]}),
        )
        titles = self._titles(findings)
        self.assertIn("DMARC em modo monitoramento (p=none)", titles)

    def test_wildcard(self):
        findings = dnsaudit.analyze(
            "exemplo.test",
            self._records(wildcard={"answers": ["203.0.113.99"]}),
        )
        self.assertIn("Wildcard DNS ativo", self._titles(findings))

    def test_clean_txt_multipart_and_clean_domain_rejects_ip(self):
        cleaned = dnsaudit._clean_txt('"v=spf1 " "include:_spf.exemplo.test -all"')
        self.assertEqual(cleaned, "v=spf1 include:_spf.exemplo.test -all")
        with self.assertRaises(ValueError):
            dnsaudit.clean_domain("8.8.8.8")


class TlsTargetTests(unittest.TestCase):
    def test_parse_target(self):
        self.assertEqual(tlsaudit.parse_target("exemplo.com"), ("exemplo.com", 443))
        self.assertEqual(tlsaudit.parse_target("exemplo.com:8443"), ("exemplo.com", 8443))
        self.assertEqual(tlsaudit.parse_target("https://exemplo.com/path"), ("exemplo.com", 443))
        self.assertEqual(tlsaudit.parse_target("[::1]:4443"), ("::1", 4443))

    def test_cli_tls_port_defaults_to_none(self):
        args = cli.build_parser().parse_args(["tls", "exemplo.com:8443"])
        self.assertIsNone(args.port)


class WhoisDateTests(unittest.TestCase):
    def test_parse_date(self):
        parsed = whois_lookup._parse_date("2027-01-02T03:04:05Z")
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.tzinfo, timezone.utc)
        self.assertIsNone(whois_lookup._parse_date("data-invalida"))

    def test_kind_recognizes_ip_with_spaces_or_port(self):
        self.assertEqual(whois_lookup._kind(" 8.8.8.8 "), ("ip", "8.8.8.8"))
        self.assertEqual(whois_lookup._kind("1.1.1.1:443"), ("ip", "1.1.1.1"))
        self.assertEqual(whois_lookup._kind("[2001:4860:4860::8888]:443"), ("ip", "2001:4860:4860::8888"))


class AssistantSuggestionTests(unittest.TestCase):
    def test_scan_suggestion_extracts_ip(self):
        commands = assistant.suggest_commands("escaneie as portas de 192.168.0.10")
        self.assertIn("tps scan 192.168.0.10", commands)

    def test_dns_suggestion_extracts_domain(self):
        commands = assistant.suggest_commands("analise o dns de exemplo.com")
        self.assertIn("tps dns exemplo.com", commands)

    def test_dns_prefers_domain_over_ip(self):
        commands = assistant.suggest_commands("escaneie 192.168.0.10 e veja o dns de exemplo.com")
        self.assertIn("tps scan 192.168.0.10", commands)
        self.assertIn("tps dns exemplo.com", commands)

    def test_tools_suggestion(self):
        commands = assistant.suggest_commands("quais ferramentas de web existem?")
        self.assertIn("tps tools", commands)

    def test_tls_suggestion(self):
        commands = assistant.suggest_commands("verifique o certificado de exemplo.com")
        self.assertIn("tps tls exemplo.com", commands)


if __name__ == "__main__":
    unittest.main()
