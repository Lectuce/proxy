import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.request import urlopen

from scripts.proxy_pool_server import (
    PoolProxy,
    ProxyPoolManager,
    create_server,
    load_proxies_from_json,
    normalize_proxy_entry,
    verify_proxy,
)


class ProxyPoolServerTests(unittest.TestCase):
    def test_normalize_filters_non_http_and_invalid_ports(self):
        self.assertEqual(normalize_proxy_entry("Socks5", "1.2.3.4", 1080), [])
        self.assertEqual(normalize_proxy_entry("Http", "1.2.3.4", 0), [])
        self.assertEqual(normalize_proxy_entry("Http", "", 8080), [])

        http_items = normalize_proxy_entry("Http, Https", "1.2.3.4", 8080, country="cn", anonymity="Elite")
        self.assertEqual(len(http_items), 1)
        self.assertEqual(http_items[0].proxy, "http://1.2.3.4:8080")
        self.assertEqual(http_items[0].country, "CN")
        self.assertEqual(http_items[0].anonymity, "elite")

        https_items = normalize_proxy_entry("Https", "5.6.7.8", "8443")
        self.assertEqual(len(https_items), 1)
        self.assertEqual(https_items[0].proxy, "https://5.6.7.8:8443")

    def test_load_proxies_from_json_formats(self):
        with tempfile.TemporaryDirectory() as tmp:
            p1 = Path(tmp) / "proxies.json"
            p1.write_text(
                json.dumps(
                    {
                        "data": [
                            {"ip": "1.1.1.1", "port": 80, "protocol": "Http", "country": "CN", "anonymity": "Elite"},
                            {"ip": "2.2.2.2", "port": 1080, "protocol": "Socks5", "country": "CN", "anonymity": "Elite"},
                            {"ip": "3.3.3.3", "port": 443, "protocol": "Https", "country": "US", "anonymity": "Anonymous"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            cn_only = load_proxies_from_json(p1, countries={"CN"})
            self.assertEqual([x.proxy for x in cn_only], ["http://1.1.1.1:80"])

            p2 = Path(tmp) / "free_proxies.json"
            p2.write_text(
                json.dumps(
                    {
                        "KuaidailiProxiedSession": [
                            {"ip": "4.4.4.4", "port": "8888", "protocol": "http", "country_code": "CN", "anonymity": "elite"}
                        ]
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_proxies_from_json(p2)
            self.assertEqual([x.proxy for x in loaded], ["http://4.4.4.4:8888"])

    def test_http_endpoint_serves_lianjia_compatible_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "proxies.json"
            p.write_text(
                json.dumps(
                    {
                        "data": [
                            {"ip": "10.0.0.1", "port": 8080, "protocol": "Http", "country": "CN", "anonymity": "Elite"},
                            {"ip": "10.0.0.2", "port": 1080, "protocol": "Socks5", "country": "CN", "anonymity": "Elite"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            pool = ProxyPoolManager(mode="file", proxies_json=p, no_verify=True, min_pool=1)
            pool.start()
            server = create_server("127.0.0.1", 0, pool, wait_timeout=2.0)
            port = server.server_address[1]
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            try:
                with urlopen(f"http://127.0.0.1:{port}/get/?type=https", timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
                    body = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(body, {"proxy": "http://10.0.0.1:8080"})

                with urlopen(f"http://127.0.0.1:{port}/status", timeout=3) as resp:
                    self.assertEqual(resp.status, 200)
                    st = json.loads(resp.read().decode("utf-8"))
                    self.assertEqual(st["mode"], "file")
            finally:
                pool.stop()
                server.shutdown()
                server.server_close()

    def test_verify_proxy_rejects_forbidden_pages(self):
        class FakeProxyHandler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def do_GET(self):
                if "forbidden" in self.path:
                    body = "<html><body>抱歉，访问异常</body></html>".encode("utf-8")
                elif "ok" in self.path:
                    body = b'<html><body><ul class="sellListContent"></ul></body></html>'
                else:
                    body = b"<html><body>empty</body></html>"
                self.send_response(200)
                self.end_headers()
                self.wfile.write(body)

        srv = HTTPServer(("127.0.0.1", 0), FakeProxyHandler)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            item = PoolProxy(proxy=f"http://127.0.0.1:{port}", scheme="http")
            self.assertIsNone(verify_proxy(item, f"http://127.0.0.1:{port}/forbidden", timeout=2.0, must_contain="sellListContent"))
            self.assertIsNone(verify_proxy(item, f"http://127.0.0.1:{port}/empty", timeout=2.0, must_contain="sellListContent"))
            ok = verify_proxy(item, f"http://127.0.0.1:{port}/ok", timeout=2.0, must_contain="sellListContent")
            self.assertIsNotNone(ok)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
