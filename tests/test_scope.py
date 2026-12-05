import os
import tempfile
import unittest
from unittest import mock

from tps import scope


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {"TPS_HOME": self.tmp.name})
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.tmp.cleanup()

    def test_classify_local_networks(self):
        self.assertEqual(scope.classify("127.0.0.1"), "loopback")
        self.assertEqual(scope.classify("192.168.1.10"), "private")
        self.assertEqual(scope.classify("10.1.2.3"), "private")
        self.assertEqual(scope.classify("172.20.0.5"), "private")
        self.assertEqual(scope.classify("8.8.8.8"), "public")
        self.assertEqual(scope.classify("100.64.0.1"), "public")

    def test_auto_authorization(self):
        self.assertTrue(scope.is_auto_authorized("127.0.0.1"))
        self.assertTrue(scope.is_auto_authorized("192.168.0.5"))
        self.assertFalse(scope.is_auto_authorized("1.1.1.1"))

    def test_normalize_host(self):
        self.assertEqual(scope.normalize_host("https://exemplo.com/path"), "exemplo.com")
        self.assertEqual(scope.normalize_host("exemplo.com:8443"), "exemplo.com")
        self.assertEqual(scope.normalize_host("[::1]:8080"), "::1")
        self.assertEqual(scope.normalize_host("Exemplo.COM."), "exemplo.com")

    def test_private_target_allowed_without_entry(self):
        target = scope.check("192.168.1.1")
        self.assertEqual(target.ips, ["192.168.1.1"])
        self.assertIn("local", target.basis)

    def test_public_target_blocked(self):
        with self.assertRaises(scope.AuthorizationError):
            scope.check("8.8.8.8")

    def test_authorize_then_check_then_revoke(self):
        with self.assertRaises(scope.AuthorizationError):
            scope.authorize("192.0.2.10", "curto")
        entry = scope.authorize("192.0.2.10", "laboratorio isolado do dono")
        self.assertEqual(entry["target"], "192.0.2.10")
        target = scope.check("192.0.2.10")
        self.assertIn("autorizado", target.basis)
        self.assertEqual(scope.revoke("192.0.2.10"), 1)
        with self.assertRaises(scope.AuthorizationError):
            scope.check("192.0.2.10")

    def test_cidr_authorization(self):
        scope.authorize("192.0.2.0/28", "faixa de teste do laboratorio")
        target = scope.check("192.0.2.5")
        self.assertIn("autorizado", target.basis)

    def test_check_cidr(self):
        self.assertEqual(scope.check_cidr("192.168.10.0/24"), "192.168.10.0/24")
        self.assertEqual(scope.check_cidr("127.0.0.1/32"), "127.0.0.1/32")
        with self.assertRaises(scope.AuthorizationError):
            scope.check_cidr("0.0.0.0/0")
        with self.assertRaises(scope.AuthorizationError):
            scope.check_cidr("198.51.100.0/24")
        scope.authorize("198.51.100.0/24", "faixa publica do meu laboratorio")
        self.assertEqual(scope.check_cidr("198.51.100.0/24"), "198.51.100.0/24")

    def test_non_canonical_cidr_is_normalized(self):
        entry = scope.authorize("198.51.100.7/24", "faixa publica com host bits")
        self.assertEqual(entry["target"], "198.51.100.0/24")
        self.assertEqual(scope.check_cidr("198.51.100.0/24"), "198.51.100.0/24")
        self.assertEqual(scope.revoke("198.51.100.7/24"), 1)


if __name__ == "__main__":
    unittest.main()
