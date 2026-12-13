"""Daily AWS security and cost checker."""
import os

import boto3

RISKY_PORTS = {22: "SSH", 3389: "RDP"}
ANYWHERE = {"0.0.0.0/0", "::/0"}


def open_ports(rule):
    """Return the risky ports that this inbound rule opens to the internet."""
    sources = [r["CidrIp"] for r in rule.get("IpRanges", [])]
    sources += [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])]
    if not ANYWHERE.intersection(sources):
        return []
    protocol = rule.get("IpProtocol")
    if protocol == "-1":  # all traffic
        return list(RISKY_PORTS)
    if protocol != "tcp":
        return []
    return [p for p in RISKY_PORTS if rule["FromPort"] <= p <= rule["ToPort"]]


def check_security_groups(ec2):
    findings = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        for group in page["SecurityGroups"]:
            ports = {p for rule in group["IpPermissions"] for p in open_ports(rule)}
            for port in sorted(ports):
                findings.append(
                    f"SECURITY: {group['GroupId']} ({group['GroupName']}) "
                    f"leaves {RISKY_PORTS[port]} open to the internet"
                )
    return findings


def check_volumes(ec2):
    findings = []
    for page in ec2.get_paginator("describe_volumes").paginate():
        for volume in page["Volumes"]:
            label = f"{volume['VolumeId']} ({volume['Size']} GiB)"
            if volume["State"] == "available":
                findings.append(f"COST: {label} is not attached to any server")
            if not volume["Encrypted"]:
                findings.append(f"COMPLIANCE: {label} is not encrypted")
    return findings


def lambda_handler(event, context):
    ec2 = boto3.client("ec2")
    findings = check_security_groups(ec2) + check_volumes(ec2)
    message = "\n".join(findings) if findings else "No problems found."
    print(message)
    boto3.client("sns").publish(
        TopicArn=os.environ["TOPIC_ARN"],
        Subject=f"AWS checker: {len(findings)} finding(s)",
        Message=message,
    )
    return {"findings": len(findings)}
