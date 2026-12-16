"""Regression checks for HTTP EVE validation; no native engine execution."""
from __future__ import annotations

import copy
import json
import tempfile
import unittest
from pathlib import Path

from scripts.test_suricata import check_http_eve


class HttpEveValidationTests(unittest.TestCase):
    def setUp(self):
        self.manifest = {"sid": 9001002, "revision": 1,
                         "client_ip": "192.0.2.10", "server_ip": "192.0.2.20"}
        self.fixture = {"transactions": [
            {"url": "/dev1.exe", "method": "GET", "status": 200,
             "length": 1024, "content_type": "application/octet-stream", "expected_alerts": 1},
            {"url": "/neg1.exe", "method": "GET", "status": 200,
             "length": 33, "content_type": "application/octet-stream", "expected_alerts": 0}]}
        self.http = []
        for flow_id, tx in enumerate(self.fixture["transactions"], 1):
            # Native HTTP records omit app_proto; addresses use LOG_DIR_FLOW.
            self.http.append({"event_type": "http", "flow_id": flow_id, "tx_id": 0,
                              "src_ip": "192.0.2.10", "dest_ip": "192.0.2.20", "proto": "TCP",
                              "http": {"url": tx["url"], "http_method": tx["method"],
                                       "status": tx["status"], "length": tx["length"],
                                       "http_content_type": tx["content_type"]}})
        self.alert = {"event_type": "alert", "flow_id": 1, "tx_id": 0,
                      "src_ip": "192.0.2.20", "dest_ip": "192.0.2.10",
                      "app_proto": "http", "direction": "to_client",
                      "http": {"url": "/dev1.exe"},
                      "alert": {"signature_id": 9001002, "rev": 1}}

    def check(self, records):
        with tempfile.TemporaryDirectory(prefix="dac-http-eve-") as directory:
            path = Path(directory) / "eve.json"
            path.write_text("\n".join(json.dumps(row) for row in records), encoding="utf-8")
            return check_http_eve(path, self.fixture, self.manifest)

    def test_native_http_without_app_proto_and_alert_before_http(self):
        result = self.check([self.alert, *self.http])
        self.assertEqual(result["alerts"], {"/dev1.exe": 1})
        self.assertEqual(result["http"], {"/dev1.exe": 1, "/neg1.exe": 1})

    def test_optional_http_app_proto(self):
        records = copy.deepcopy(self.http)
        for row in records:
            row["app_proto"] = "http"
        self.check([*records, self.alert])

    def test_wrong_optional_protocol_is_rejected(self):
        for protocol in ("http2", "tls", None):
            with self.subTest(protocol=protocol):
                records = copy.deepcopy(self.http)
                records[0]["app_proto"] = protocol
                with self.assertRaisesRegex(ValueError, "unexpected app_proto"):
                    self.check([*records, self.alert])

    def test_incorrect_http_endpoints_are_rejected(self):
        for source, dest in (("192.0.2.20", "192.0.2.10"), (None, "192.0.2.20"),
                             ("192.0.2.99", "192.0.2.20")):
            with self.subTest(source=source, dest=dest):
                records = copy.deepcopy(self.http)
                records[0].update(src_ip=source, dest_ip=dest)
                with self.assertRaisesRegex(ValueError, "endpoints differ"):
                    self.check([*records, self.alert])

    def test_alert_direction_and_identity_remain_strict(self):
        for changes in ({"direction": "to_server"}, {"src_ip": "192.0.2.10"},
                        {"app_proto": "tls"}, {"tx_id": 1},
                        {"alert": {"signature_id": 2034635, "rev": 4}}):
            with self.subTest(changes=changes):
                alert = copy.deepcopy(self.alert)
                alert.update(changes)
                with self.assertRaises(ValueError):
                    self.check([*self.http, alert])

    def test_missing_duplicate_and_negative_alerts_are_rejected(self):
        negative = copy.deepcopy(self.alert)
        negative.update(flow_id=2, http={"url": "/neg1.exe"})
        for rows in ([self.alert, self.http[0]], [self.alert, *self.http, self.http[0]],
                     self.http, [self.alert, self.alert, *self.http],
                     [self.alert, negative, *self.http]):
            with self.subTest(records=len(rows)):
                with self.assertRaises(ValueError):
                    self.check(rows)


if __name__ == "__main__":
    unittest.main()
