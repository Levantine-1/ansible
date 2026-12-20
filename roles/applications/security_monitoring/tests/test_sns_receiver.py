#!/usr/bin/env python3
"""Tests for sns_receiver.py's trust decisions (no network).

A throwaway RSA key and certificate stand in for AWS's signing cert, so the
real signature code path runs. Must reject anything AWS didn't sign for our
topic.   python3 tests/test_sns_receiver.py
"""
import base64
import datetime as dt
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.x509.oid import NameOID

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(os.path.dirname(HERE), "files"))
os.environ.update(SNS_HOOK_TOKEN="t0ken", SNS_TOPIC_ARN="arn:aws:sns:us-west-2:975050308029:cost-alerts")
import sns_receiver as r  # noqa: E402

PASS, FAIL = [], []


def check(name, cond, detail=""):
    (PASS if cond else FAIL).append(name)
    print(f"  {'ok  ' if cond else 'FAIL'} {name}" + (f"  -- {detail}" if detail and not cond else ""))


key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "sns.amazonaws.com")])
now = dt.datetime.now(dt.timezone.utc)
cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(1).not_valid_before(now).not_valid_after(now + dt.timedelta(days=1))
        .sign(key, hashes.SHA256()))
CERT_URL = "https://sns.us-west-2.amazonaws.com/SimpleNotificationService-abc.pem"
r._cert_cache[CERT_URL] = cert


def signed(msg, version="2"):
    msg = dict(msg, SigningCertURL=msg.get("SigningCertURL", CERT_URL), SignatureVersion=version)
    algo = hashes.SHA256() if version == "2" else hashes.SHA1()
    msg["Signature"] = base64.b64encode(key.sign(r.string_to_sign(msg), padding.PKCS1v15(), algo)).decode()
    return msg


note = {"Type": "Notification", "MessageId": "m1", "TopicArn": os.environ["SNS_TOPIC_ARN"],
        "Subject": "AWS Budgets: monthly-total has exceeded your alert threshold", "Message": "over budget",
        "Timestamp": "2026-12-20T00:00:00Z"}
conf = {"Type": "SubscriptionConfirmation", "MessageId": "m2", "TopicArn": os.environ["SNS_TOPIC_ARN"],
        "Message": "confirm", "SubscribeURL": "https://sns.us-west-2.amazonaws.com/?Action=ConfirmSubscription",
        "Token": "tok", "Timestamp": "2026-12-20T00:00:00Z"}

print("\n== SNS signature and topic checks ==")
check("genuine notification (SHA256) accepted", r.verify(signed(note))[0])
check("genuine notification (SHA1, v1) accepted", r.verify(signed(note, "1"))[0])
check("genuine subscription confirmation accepted", r.verify(signed(conf))[0])
m = signed(note); m["Message"] = "tampered"
check("tampered message rejected", not r.verify(m)[0])
m = signed(note); m["Signature"] = base64.b64encode(b"x" * 256).decode()
check("forged signature rejected", not r.verify(m)[0])
check("other topic rejected", not r.verify(signed(dict(note, TopicArn="arn:aws:sns:us-west-2:1:evil")))[0])
for url in ("http://sns.us-west-2.amazonaws.com/x.pem", "https://evil.com/x.pem",
            "https://sns.us-west-2.amazonaws.com.evil.com/x.pem", "https://sns.us-west-2.amazonaws.com/../x.txt"):
    check(f"untrusted cert URL rejected: {url}", not r.verify(signed(dict(note, SigningCertURL=url)))[0])
check("unknown signature version rejected", not r.verify(dict(signed(note), SignatureVersion="9"))[0])

print("\n== summaries ==")
s = r.summarise("x", '{"anomalyId":"a1","accountId":"975050308029","impact":{"totalImpact":123.4,'
                     '"totalExpectedSpend":1,"totalActualSpend":124.4},"rootCauses":[{"service":"Amazon EC2",'
                     '"region":"us-east-1","usageType":"BoxUsage:p4d.24xlarge"}]}')
check("anomaly JSON summarised with impact and root cause", "123.4" in s and "p4d.24xlarge" in s, s)
check("budget text summarised", "over budget" in r.summarise("AWS Budgets: x", "over budget"))

print(f"\n{len(PASS)} passed, {len(FAIL)} failed")
sys.exit(1 if FAIL else 0)
