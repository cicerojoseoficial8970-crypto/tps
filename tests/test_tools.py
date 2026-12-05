import unittest

from tps.tools import cve, hostaudit, netinfo, netscan, webaudit

NMAP_XML = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap">
  <host>
    <status state="up" reason="user-set"/>
    <address addr="192.168.1.20" addrtype="ipv4"/>
    <hostnames><hostname name="lab.local" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="9.6" extrainfo="Ubuntu">
          <cpe>cpe:/a:openbsd:openssh:9.6</cpe>
        </service>
      </port>
      <port protocol="tcp" portid="6379">
        <state state="open" reason="syn-ack"/>
        <service name="redis" product="Redis" version="7.0.0"/>
      </port>
      <port protocol="tcp" portid="9999">
        <state state="closed" reason="reset"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""

SS_OUTPUT = """tcp LISTEN 0 4096 0.0.0.0:8022 0.0.0.0:*
tcp LISTEN 0 128 127.0.0.1:3306 0.0.0.0:*
tcp LISTEN 0 128 [::]:6379 [::]:*
udp UNCONN 0 0 0.0.0.0:5353 0.0.0.0:*
"""


class NetscanTests(unittest.TestCase):
    def test_parse_xml(self):
        data = netscan.parse_xml(NMAP_XML)
        self.assertEqual(len(data["hosts"]), 1)
        host = data["hosts"][0]
        self.assertEqual(host["addresses"][0]["ip"], "192.168.1.20")
        self.assertEqual([p["port"] for p in host["ports"]], [22, 6379, 9999])
        ssh = host["ports"][0]
        self.assertEqual(ssh["service"]["product"], "OpenSSH")
        self.assertEqual(ssh["state"], "open")

    def test_nmap_command_adds_ipv6_flag(self):
        cmd = netscan._nmap_command(["::1"], "22", 100, True, False, ipv6=True)
        self.assertIn("-6", cmd)


class WebAuditTests(unittest.TestCase):
    def test_missing_headers_generate_findings(self):
        findings = webaudit.analyze_headers({}, "https://lab.local/", tls={"verified": True, "version": "TLSv1.3"})
        titles = {f.title for f in findings}
        self.assertIn("HSTS ausente", titles)
        self.assertIn("Content-Security-Policy ausente", titles)
        self.assertIn("Protecao contra clickjacking ausente", titles)
        mediums = [f for f in findings if f.severity == "medium"]
        self.assertGreaterEqual(len(mediums), 3)

    def test_good_headers_have_no_medium_plus(self):
        headers = {
            "strict-transport-security": ["max-age=31536000; includeSubDomains"],
            "content-security-policy": ["default-src 'self'; frame-ancestors 'none'"],
            "x-content-type-options": ["nosniff"],
            "x-frame-options": ["DENY"],
            "referrer-policy": ["strict-origin-when-cross-origin"],
            "permissions-policy": ["geolocation=()"],
            "set-cookie": ["session=abc; Secure; HttpOnly; SameSite=Strict"],
        }
        findings = webaudit.analyze_headers(headers, "https://lab.local/", tls={"verified": True, "version": "TLSv1.3"})
        serious = [f for f in findings if f.severity in {"medium", "high", "critical"}]
        self.assertEqual(serious, [])

    def test_bad_cookie_flags(self):
        headers = {"set-cookie": ["session=abc"]}
        findings = webaudit.analyze_headers(headers, "https://lab.local/", tls={"verified": True, "version": "TLSv1.3"})
        cookie_findings = [f for f in findings if f.title.startswith("Cookie")]
        self.assertTrue(cookie_findings)
        self.assertEqual(cookie_findings[0].severity, "medium")


class HostAuditTests(unittest.TestCase):
    def test_parse_ss(self):
        sockets = hostaudit.parse_ss(SS_OUTPUT)
        self.assertEqual(len(sockets), 4)
        by_port = {s["port"]: s for s in sockets}
        self.assertTrue(by_port[8022]["wildcard"])
        self.assertFalse(by_port[3306]["wildcard"])
        self.assertEqual(by_port[3306]["address"], "127.0.0.1")
        self.assertTrue(by_port[6379]["wildcard"])
        self.assertEqual(by_port[5353]["protocol"], "udp")


class NetinfoTests(unittest.TestCase):
    def test_parse_ifconfig(self):
        sample = (
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            "        inet 127.0.0.1  netmask 255.0.0.0\n\n"
            "wlan0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            "        inet 192.168.1.4  netmask 255.255.255.0  broadcast 192.168.1.255\n"
        )
        interfaces = netinfo.parse_ifconfig(sample)
        self.assertEqual(len(interfaces), 2)
        self.assertEqual(interfaces[0], {"name": "lo", "state": "UP", "addresses": ["127.0.0.1/8"]})
        self.assertEqual(interfaces[1], {"name": "wlan0", "state": "UP", "addresses": ["192.168.1.4/24"]})


class CveTests(unittest.TestCase):
    def test_parse_nvd(self):
        payload = {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": "CVE-2024-0001",
                        "published": "2024-01-02T00:00:00.000",
                        "vulnStatus": "Analyzed",
                        "descriptions": [{"lang": "en", "value": "Example flaw."}, {"lang": "es", "value": "Fallo."}],
                        "metrics": {
                            "cvssMetricV31": [
                                {
                                    "source": "nvd@nist.gov",
                                    "cvssData": {
                                        "baseScore": 9.8,
                                        "baseSeverity": "CRITICAL",
                                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    },
                                }
                            ]
                        },
                        "references": [{"url": "https://example.com/advisory"}],
                    }
                }
            ]
        }
        items = cve.parse_nvd(payload)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["id"], "CVE-2024-0001")
        self.assertEqual(items[0]["severity"], "critical")
        self.assertAlmostEqual(items[0]["score"], 9.8)


if __name__ == "__main__":
    unittest.main()
