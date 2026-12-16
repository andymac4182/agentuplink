#!/usr/bin/env python3
"""Certbot manual DNS hook. Only the new demo name is in the IAM policy."""
import os
import re
import sys
import time

import boto3


def update(action, name, zone, value):
    if action not in ("CREATE", "DELETE"):
        raise ValueError("unexpected DNS action")
    if name != os.environ["DEMO_DOMAIN"] or not re.fullmatch(r"[A-Za-z0-9_-]{43}", value):
        raise ValueError("unexpected certificate challenge")
    dns = boto3.client("route53", region_name="us-east-1")
    change = dns.change_resource_record_sets(
        HostedZoneId=zone,
        ChangeBatch={"Changes": [{
            "Action": action,
            "ResourceRecordSet": {
                "Name": f"_acme-challenge.{name}.",
                "Type": "TXT",
                "TTL": 30,
                "ResourceRecords": [{"Value": f'"{value}"'}],
            },
        }]},
    )
    dns.get_waiter("resource_record_sets_changed").wait(
        Id=change["ChangeInfo"]["Id"], WaiterConfig={"Delay": 5, "MaxAttempts": 48}
    )
    if action == "CREATE":
        time.sleep(15)


if __name__ == "__main__":
    update(sys.argv[1], os.environ["CERTBOT_DOMAIN"], os.environ["DEMO_ZONE"],
           os.environ["CERTBOT_VALIDATION"])
