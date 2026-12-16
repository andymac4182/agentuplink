#!/usr/bin/env python3
"""Import this demo's single host-generated client identity in us-east-1."""
import os
from pathlib import Path
import re
import sys

import boto3


def main():
    os.umask(0o077)
    root = Path(sys.argv[1]).resolve()
    stack = os.environ["DEMO_STACK"]
    acm = root / "import-to-acm"
    arn_file = acm / "certificate-arn"
    if not re.fullmatch(r"[A-Za-z][A-Za-z0-9-]{0,127}", stack):
        raise ValueError("invalid stack name")
    if arn_file.exists():
        print(arn_file.read_text().strip())
        return
    cert = acm / "cloudfront-origin-client-cert.pem"
    key = acm / "cloudfront-origin-client-key.pem"
    ca = acm / "cloudfront-origin-client-ca.pem"
    # In ACM's API the leaf goes in Certificate, never in CertificateChain.
    response = boto3.client("acm", region_name="us-east-1").import_certificate(
        Certificate=cert.read_bytes(),
        PrivateKey=key.read_bytes(),
        CertificateChain=ca.read_bytes(),
        Tags=[{"Key": "AgentUplinkDemo", "Value": stack}],
    )
    arn = response["CertificateArn"]
    with arn_file.open("x") as output:
        output.write(arn + "\n")
    print(arn)


if __name__ == "__main__":
    main()
