#!/usr/bin/env python3
"""Rehearse an invited guest's read-only AWS test before sharing the URL."""
import argparse
import http.client
import json
from pathlib import Path
import re
import ssl
import subprocess
import sys
import uuid


STATUS = "/status?detail=1"
NODES = ("aws-demo", "aws-demo-replica")
LIMIT = 32768


class NotReady(Exception):
    """A fixed diagnostic safe to show in front of a guest."""


def require(condition, message):
    if not condition:
        raise NotReady(message)


class Guest:
    """One fresh HTTPS session. No redirect, cookie jar, cache or disk state."""

    def __init__(self, domain):
        require(re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain), "Check the demo hostname.")
        self.domain = domain
        self.context = ssl.create_default_context()
        self.context.minimum_version = ssl.TLSVersion.TLSv1_3
        self.cookie = None

    def request(self, route, body=None, *, expected=200):
        connection = http.client.HTTPSConnection(self.domain, context=self.context, timeout=20)
        try:
            headers = {"Origin": "https://" + self.domain, "Content-Type": "application/json"}
            if self.cookie:
                headers["Cookie"] = self.cookie
            connection.request("GET" if body is None else "POST", route,
                               None if body is None else json.dumps(body), headers)
            response = connection.getresponse()
            require(response.status != 429, "The demo is busy. Wait a minute before checking again.")
            require(response.status == expected, "Unexpected guest portal status on " + route)
            if route == "/api/pair":
                cookie = response.getheader("Set-Cookie", "").split("; ")
                require(re.fullmatch(r"__Host-uplink-demo=[\w-]{43}", cookie[0], re.ASCII)
                        and {"Secure", "HttpOnly", "SameSite=Strict", "Path=/"} <= set(cookie[1:]),
                        "The guest portal did not return a secure session.")
                self.cookie = cookie[0]
            payload = response.read(LIMIT + 1)
            require(len(payload) <= LIMIT, "The guest portal response was too large.")
            if route == "/":
                require(b'id="pair-button"' in payload, "The guest start button is missing.")
                return
            data = json.loads(payload)
            require(isinstance(data, dict), "Unexpected guest portal response.")
            return data
        finally:
            connection.close()

    def approve(self, code, bundle):
        require(isinstance(code, str) and re.fullmatch(r"\d{4}-\d{4}", code, re.ASCII),
                "The guest code was missing.")
        # The operator's existing helper keeps signing material local. Only
        # the code from this command's own fresh session is approved.
        result = subprocess.run(
            [sys.executable, "-I", "-B", str(Path(__file__).with_name("approve.py")),
             "--domain", self.domain, "--bundle", str(bundle)],
            input=code + "\n", text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=40, check=False)
        require(result.returncode == 0, "Could not approve the test browser. Check the hosted group.")


def probe(guest, target, service):
    value = guest.request("/api/run", {**target, "service": service, "path": STATUS})
    require(value.get("status") == 200, "The relay could not reach a hosted service.")
    data = json.loads(value["body"])
    require(isinstance(data, dict) and data.get("status") == "ok" and data.get("path") == "/status"
            and data.get("detail") == 1, "Unexpected response from the status service.")
    return data


def check(guest, bundle, group, service):
    guest.request("/")
    guest.request("/api/run", {}, expected=401)
    try:
        pending = guest.request("/api/pair", {})
        require(pending.get("state") == "pending", "Could not start a fresh guest session.")
        guest.approve(pending.get("code"), bundle)
        session = guest.request("/api/session")
        targets = session.get("targets")
        require(session.get("state") == "ready" and 0 < session.get("expires_in", 0) <= 600
                and isinstance(targets, list) and len(targets) == 4
                and targets[0].get("group") == group
                and all(t.get("service") == service for t in targets[:3])
                and targets[3].get("service") != service,
                "The guest session does not match this hosted group.")
        members = targets[1:3]
        ids = [t["device"] for t in members]
        require(len(set(ids)) == 2 and all(str(uuid.UUID(i)) == i for i in ids)
                and targets[3].get("device") not in ids, "The hosted exit IDs are not distinct.")
        replies = [probe(guest, {"group": group}, service).get("client") for _ in range(2)]
        require(all(name in NODES for name in replies), "An unexpected node answered the group.")
        for device, name in zip(ids, NODES):
            require(probe(guest, {"device": device}, service).get("client") == name,
                    "One of the two hosted exit nodes did not answer directly.")
        print("The group and both hosted exit nodes answered.")
        if replies[0] == replies[1]:
            print("Both group calls used the same exit. Other guests can affect selection.")
        if "gateways" in targets[0]:
            services = targets[0]["gateways"]
            require(set(services) == {"orders", "reports"} and len(set(services.values())) == 2
                    and all(t.get("gateways") == services for t in members),
                    "The two exit nodes have different gateway routes.")
            live = guest.request("/api/live")["nodes"]
            require(len(live) == 2 and all(n and n["ready"] is True for n in live),
                    "Live status is missing or an exit is offline.")
            gateways = set()
            for _ in range(2):
                for device in ids:
                    for name, selector in services.items():
                        result = probe(guest, {"device": device}, selector)
                        require(result.get("service") == name and result.get("exchanged") is True
                                and result.get("gateway") in ("Envoy 1", "Envoy 2"),
                                "The gateway token exchange did not complete.")
                        gateways.add(result["gateway"])
            require(len(gateways) == 2,
                    "Only one Envoy answered. Check both gateways before demonstrating redundancy.")
            print("Both exits reported ready. Token exchange passed. Both Envoys answered.")
        else:
            print("This group offers status only. No Envoy routes were checked.")
    finally:
        if guest.cookie:
            require(guest.request("/api/logout", {}).get("state") == "signed_out",
                    "The test browser could not sign out.")
            guest.cookie = None
    guest.request("/api/run", {}, expected=401)
    print("Signed out. Ready to share https://" + guest.domain + "/")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", required=True)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--group", type=uuid.UUID, required=True)
    parser.add_argument("--service", type=uuid.UUID, required=True)
    args = parser.parse_args()
    try:
        check(Guest(args.domain), args.bundle, str(args.group), str(args.service))
    except NotReady as error:
        sys.exit(str(error))
    except (OSError, ValueError, KeyError, TypeError, AttributeError,
            subprocess.SubprocessError, http.client.HTTPException):
        sys.exit("Check the portal, operator bundle and hosted services before sharing.")
