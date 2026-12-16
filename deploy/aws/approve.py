#!/usr/bin/env python3
"""Approve a browser you recognize for the hosted HTTP demo."""
import argparse
import http.client
import json
from pathlib import Path
import re
import ssl
import subprocess
import sys


def approve(domain, code, bundle):
    if not re.fullmatch(r"[a-z0-9.-]+\.[a-z]{2,}", domain):
        raise ValueError("expected the demo hostname")
    if not re.fullmatch(r"[0-9]{4}-?[0-9]{4}", code):
        raise ValueError("enter the eight digits from the demo page")
    code = code.replace("-", "")
    result = subprocess.run(
        [sys.executable, "-B", "-P", str(Path(__file__).with_name("prepare.py")),
         "token", "--bundle", str(bundle), "--ttl", "600"],
        stdout=subprocess.PIPE, check=True, timeout=15,
    )
    connection = http.client.HTTPSConnection(domain, context=ssl.create_default_context(), timeout=20)
    try:
        connection.request(
            "POST", "/api/approve",
            body=json.dumps({"code": code[:4] + "-" + code[4:]}),
            headers={"Authorization": "Bearer " + result.stdout.decode("ascii").strip(),
                     "Origin": "https://" + domain, "Content-Type": "application/json"},
        )
        response = connection.getresponse()
        if response.status == 200 and json.loads(response.read(256)) == {"approved": True}:
            return
        if response.status in {502, 503, 504}:
            raise ValueError("relay or hosted status service unavailable")
        if response.status == 429:
            raise ValueError("approval is busy, please wait a minute")
        raise ValueError("the code expired, was already used or the relay refused authorization")
    finally:
        connection.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--domain", required=True, help="your trusted HTTPS tester hostname")
    parser.add_argument("--bundle", type=Path, required=True, help="the issuer's client bundle")
    args = parser.parse_args()
    print("Approving one browser on https://" + args.domain + " for up to ten minutes.")
    print("Use your own browser or confirm the guest's identity in a private conversation.")
    print("Approve only an expected request. Never share the enrollment password.")
    try:
        approve(args.domain, input("Eight digits from the demo page > ").strip(), args.bundle)
    except (ValueError, EOFError, OSError, subprocess.SubprocessError, http.client.HTTPException) as error:
        message = str(error) if type(error) is ValueError else "check the HTTPS connection and issuer bundle"
        sys.exit("Cannot approve this browser. " + message)
    print("Approved. In that browser, run the group request twice and compare the replies.")
