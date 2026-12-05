import os
import tempfile
import unittest
from unittest import mock

from tps.connectors import manager, notify


class ConnectorCatalogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"TPS_HOME": self.tmp.name}, clear=True)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_catalog_has_expected_connectors(self):
        ids = {item["id"] for item in manager.load()}
        for expected in ("whatsapp", "instagram", "telegram", "notion", "github", "webhook"):
            self.assertIn(expected, ids)

    def test_catalog_is_valid(self):
        items = manager.load()
        self.assertGreaterEqual(len(items), 20)
        for item in items:
            self.assertTrue(item["official_site"].startswith("https://"))
            self.assertTrue(item["docs"].startswith("https://"))

    def test_filter_official_mcp(self):
        official = manager.filter_connectors(official_only=True)
        self.assertTrue(official)
        self.assertTrue(all((item.get("mcp") or {}).get("official") for item in official))
        ids = {item["id"] for item in official}
        self.assertIn("github", ids)
        self.assertIn("notion", ids)

    def test_filter_by_category_and_query(self):
        social = manager.filter_connectors(category="social")
        self.assertTrue(all(item["category"] == "social" for item in social))
        found = manager.filter_connectors(query="whatsapp")
        self.assertEqual([item["id"] for item in found], ["whatsapp"])

    def test_notifier_only(self):
        items = manager.filter_connectors(notifier_only=True)
        self.assertTrue(items)
        self.assertTrue(all(item.get("notify") for item in items))


class ConnectorMcpTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"TPS_HOME": self.tmp.name}, clear=True)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_remote_mcp_for_opencode(self):
        snippet = manager.mcp_snippet(manager.get("notion"), "opencode")
        entry = snippet["mcp"]["notion"]
        self.assertEqual(entry["type"], "remote")
        self.assertEqual(entry["url"], "https://mcp.notion.com/mcp")

    def test_local_mcp_for_claude(self):
        snippet = manager.mcp_snippet(manager.get("github"), "claude")
        entry = snippet["mcpServers"]["github"]
        self.assertEqual(entry["command"], "docker")
        self.assertIn("GITHUB_PERSONAL_ACCESS_TOKEN", entry["env"])

    def test_connector_without_mcp(self):
        self.assertIsNone(manager.mcp_snippet(manager.get("instagram"), "opencode"))

    def test_invalid_client(self):
        with self.assertRaises(manager.ConnectorError):
            manager.mcp_snippet(manager.get("notion"), "vscode")

    def test_enable_disable_and_export(self):
        manager.enable("notion")
        manager.enable("github")
        self.assertTrue(manager.is_enabled("notion"))
        exported = manager.export_enabled("opencode")
        self.assertIn("notion", exported["mcp"])
        self.assertIn("github", exported["mcp"])

        exported_claude = manager.export_enabled("claude")
        self.assertIn("notion", exported_claude["mcpServers"])
        self.assertIn("github", exported_claude["mcpServers"])

        manager.disable("notion")
        manager.disable("github")
        self.assertFalse(manager.is_enabled("notion"))
        self.assertNotIn("mcp", manager.export_enabled("opencode"))

    def test_status_reports_missing_env(self):
        manager.enable("github")
        row = manager.status()[0]
        self.assertFalse(row["ready"])
        self.assertFalse(row["env"]["GITHUB_PERSONAL_ACCESS_TOKEN"])

        with mock.patch.dict(os.environ, {"GITHUB_PERSONAL_ACCESS_TOKEN": "x"}):
            row = manager.status()[0]
            self.assertTrue(row["ready"])

    def test_unknown_connector(self):
        with self.assertRaises(manager.ConnectorError):
            manager.get("nao-existe")


class ConnectorNotifyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"TPS_HOME": self.tmp.name}, clear=True)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_non_notifier_raises(self):
        with self.assertRaises(notify.NotifyError):
            notify.send(manager.get("notion"), text="oi", dry_run=True)

    def test_telegram_dry_run_hides_token(self):
        with mock.patch.dict(
            os.environ,
            {"TPS_TELEGRAM_BOT_TOKEN": "segredo", "TPS_TELEGRAM_CHAT_ID": "42"},
        ):
            outcome = notify.send(manager.get("telegram"), text="relatorio", dry_run=True)
        self.assertTrue(outcome["dry_run"])
        self.assertNotIn("segredo", outcome["url"])
        self.assertEqual(outcome["payload"]["chat_id"], "42")

    def test_missing_env_raises(self):
        with self.assertRaises(notify.NotifyError):
            notify.build_request(manager.get("slack"), "texto")

    def test_whatsapp_payload_shape(self):
        with mock.patch.dict(
            os.environ,
            {
                "TPS_WHATSAPP_TOKEN": "t",
                "TPS_WHATSAPP_PHONE_ID": "123",
                "TPS_WHATSAPP_TO": "5511999999999",
            },
        ):
            request = notify.build_request(manager.get("whatsapp"), "texto")
        self.assertEqual(request["body"]["messaging_product"], "whatsapp")
        self.assertEqual(request["body"]["type"], "text")
        self.assertEqual(request["headers"]["Authorization"], "Bearer t")


if __name__ == "__main__":
    unittest.main()
