"""Exercise the pre-demo checks without a host or an issuer key."""
from contextlib import redirect_stdout
import importlib.util
from io import StringIO
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
from uuid import UUID


SPEC = importlib.util.spec_from_file_location("guest", Path(__file__).with_name("check-guest.py"))
guest = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(guest)
GROUP, SERVICE, A, B, LAPTOP, OTHER, ORDERS, REPORTS = (str(UUID(int=i)) for i in range(1, 9))


class Portal:
    domain = "test.example.org"
    cookie = None
    signed_out = False
    approved = False
    live = True
    exchange = True
    alternate = True

    def __init__(self, gateway=True):
        self.calls = []
        self.targets = [{"group": GROUP}, {"device": A}, {"device": B}]
        for item in self.targets:
            item["service"] = SERVICE
            if gateway:
                item["gateways"] = {"orders": ORDERS, "reports": REPORTS}
        self.targets.append({"device": LAPTOP, "service": OTHER})

    def approve(self, code, bundle):
        assert code == "test-code" and self.cookie
        self.approved = True

    def request(self, route, body=None, *, expected=200):
        if route == "/":
            return
        if route == "/api/pair":
            self.cookie = "synthetic"
            return {"state": "pending", "code": "test-code"}
        if route == "/api/session":
            assert self.approved
            return {"state": "ready", "expires_in": 600, "targets": self.targets}
        if route == "/api/logout":
            self.signed_out = True
            return {"state": "signed_out"}
        if route == "/api/live":
            return {"nodes": [{"ready": self.live}, {"ready": True}]}
        assert route == "/api/run"
        if not self.cookie:
            assert expected == 401
            return {}
        assert self.approved and body["path"] == guest.STATUS
        assert body.get("device") in (A, B) or body.get("group") == GROUP
        self.calls.append(body)
        data = {"status": "ok", "path": "/status", "detail": 1}
        if body["service"] == SERVICE:
            data["client"] = guest.NODES[int(body.get("device") == B)]
        else:
            data.update(service={ORDERS: "orders", REPORTS: "reports"}[body["service"]],
                        gateway="Envoy 2" if self.alternate and len(self.calls) > 8 else "Envoy 1",
                        exchanged=self.exchange)
        return {"status": 200, "body": json.dumps(data)}


class GuestChecks(unittest.TestCase):
    def run_check(self, portal):
        with redirect_stdout(StringIO()) as output:
            try:
                guest.check(portal, Path("/unused"), GROUP, SERVICE)
            finally:
                self.assertTrue(portal.signed_out)
                self.assertIsNone(portal.cookie)
                self.assertNotIn("test-code", output.getvalue())
                self.assertNotIn(GROUP, output.getvalue())
        return output.getvalue()

    def test_group_direct_and_gateway_routes_exclude_laptop(self):
        for gateway, count in [(True, 12), (False, 4)]:
            portal = Portal(gateway)
            output = self.run_check(portal)
            self.assertIn("Ready to share https://test.example.org/", output)
            self.assertEqual(len(portal.calls), count)
            self.assertEqual("Both Envoys answered" in output, gateway)
            self.assertEqual([call.get("group") for call in portal.calls[:2]], [GROUP, GROUP])
            self.assertEqual([call["device"] for call in portal.calls[2:4]], [A, B])

    def test_incomplete_gateway_demo_fails_and_signs_out(self):
        for flag in ("live", "exchange", "alternate"):
            portal = Portal()
            setattr(portal, flag, False)
            with self.subTest(flag=flag), self.assertRaises(guest.NotReady):
                self.run_check(portal)

    def test_wrong_group_or_laptop_selected_as_member_stops_before_probe(self):
        for index, key, value in [(0, "group", OTHER), (1, "device", LAPTOP), (2, "service", OTHER)]:
            portal = Portal()
            portal.targets[index][key] = value
            with self.subTest(index=index), self.assertRaises(guest.NotReady):
                self.run_check(portal)
            self.assertFalse(portal.calls)

    def test_redirect_or_cookie_without_security_flags_is_refused(self):
        for status in (302, 200):
            with patch.object(guest.http.client, "HTTPSConnection") as factory:
                factory.return_value.getresponse.return_value = Mock(
                    status=status, getheader=Mock(return_value="__Host-uplink-demo=" + "a" * 43))
                browser = guest.Guest("test.example.org")
                with self.assertRaises(guest.NotReady):
                    browser.request("/api/pair", {})
                self.assertIsNone(browser.cookie)
                factory.assert_called_once()
                factory.return_value.close.assert_called_once()


if __name__ == "__main__":
    unittest.main()
