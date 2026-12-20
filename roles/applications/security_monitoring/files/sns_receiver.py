#!/usr/bin/env python3
"""Receive AWS cost alerts from SNS and raise them as security alerts.

Added 2026-12-20. The owner rarely reads email, so AWS Budgets and Cost
Anomaly Detection publish to the SNS topic `cost-alerts` (terraform/security),
which POSTs here:

  AWS SNS --HTTPS--> https://levantine.io/hooks/aws-sns/<token>   (AWS bastion nginx)
          --WireGuard--> this receiver on service :9097
          --> Alertmanager (alertname AwsCostAlert, category=security)
          --> Zammad ticket --> incident agent: Claude analyses whether the
              spend is legitimate and may contain it (stop, never delete).

Trust: nothing here is believed unless AWS signed it. Every message's
signature is checked against the certificate at SigningCertURL, which must
be an https URL on sns.<region>.amazonaws.com, and its TopicArn must be ours.
The secret path token only keeps casual noise out; the signature is the
security boundary. A subscription confirmation is accepted the same way:
only a signed one, for our topic, whose SubscribeURL is on amazonaws.com.

Test without spending money (signed by SNS, so it takes the real path):
  aws sns publish --topic-arn <arn> --subject "[TEST] cost alert" --message "test"
A subject starting with [TEST] raises the alert with test=true, so the
incident agent's containment runs in dry-run.
"""
import base64
import datetime as dt
import json
import os
import re
import sys
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

TOKEN = os.environ["SNS_HOOK_TOKEN"]
TOPIC_ARN = os.environ["SNS_TOPIC_ARN"]
LISTEN = os.environ.get("SNS_LISTEN", "0.0.0.0:9097")
ALERTMANAGER = os.environ.get("ALERTMANAGER_URL", "http://localhost:9093/alertmanager")
PATH = f"/hooks/aws-sns/{TOKEN}"

CERT_URL_RE = re.compile(r"^https://sns\.[a-z0-9-]+\.amazonaws\.com/[A-Za-z0-9/_.-]+\.pem$")
SUBSCRIBE_URL_RE = re.compile(r"^https://sns\.[a-z0-9-]+\.amazonaws\.com/")
_cert_cache = {}


def log(msg):
    print(msg, flush=True)


def _cert(url):
    if url not in _cert_cache:
        with urllib.request.urlopen(url, timeout=10) as r:
            _cert_cache[url] = x509.load_pem_x509_certificate(r.read())
    return _cert_cache[url]


def string_to_sign(msg):
    if msg["Type"] == "Notification":
        keys = ["Message", "MessageId", "Subject", "Timestamp", "TopicArn", "Type"]
    else:
        keys = ["Message", "MessageId", "SubscribeURL", "Timestamp", "Token", "TopicArn", "Type"]
    return "".join(f"{k}\n{msg[k]}\n" for k in keys if k in msg).encode()


def verify(msg):
    """True only for an authentic SNS message for our topic."""
    if msg.get("TopicArn") != TOPIC_ARN:
        return False, "wrong topic"
    url = msg.get("SigningCertURL", "")
    if not CERT_URL_RE.match(url):
        return False, f"untrusted cert URL {url!r}"
    algo = {"1": hashes.SHA1(), "2": hashes.SHA256()}.get(str(msg.get("SignatureVersion")))
    if algo is None:
        return False, "unknown signature version"
    try:
        _cert(url).public_key().verify(base64.b64decode(msg["Signature"]), string_to_sign(msg),
                                       padding.PKCS1v15(), algo)
    except Exception as e:  # noqa: BLE001 -- any failure means not authentic
        return False, f"bad signature ({type(e).__name__})"
    return True, ""


def summarise(subject, message):
    """Plain-language summary of a budget or anomaly notification."""
    try:
        data = json.loads(message)
    except ValueError:
        data = None
    if isinstance(data, dict) and ("impact" in data or "anomalyId" in data):
        impact = data.get("impact", {})
        causes = "; ".join(
            f"{c.get('service', '?')} in {c.get('region', '?')} ({c.get('usageType', '?')})"
            for c in (data.get("rootCauses") or [])[:5]
        )
        return (f"AWS Cost Anomaly Detection: about ${impact.get('totalImpact', '?')} above expected "
                f"(expected ${impact.get('totalExpectedSpend', '?')}, actual ${impact.get('totalActualSpend', '?')}), "
                f"anomaly {data.get('anomalyId', '?')}, account {data.get('accountId', '?')}. "
                f"Root causes: {causes or 'not given'}. Details: {data.get('anomalyDetailsLink', '')}")
    return f"AWS cost alert: {subject or '(no subject)'}. {message[:1200]}"


def raise_alert(msg):
    subject = msg.get("Subject") or ""
    test = subject.startswith("[TEST]")
    now = dt.datetime.now(dt.timezone.utc)
    labels = {
        "alertname": "AwsCostAlert",
        "category": "security",
        "severity": "critical",
        "instance": "aws/main",
        "message_id": msg.get("MessageId", "")[:36],
    }
    if test:
        labels["test"] = "true"
    alert = [{
        "labels": labels,
        "annotations": {
            "summary": ("TEST ONLY (SNS publish with a [TEST] subject): " if test else "")
                       + summarise(subject, msg.get("Message", "")),
            "description": (
                "Decide whether this spend is legitimate. Evidence: Loki {job=\"cloudtrail\"} | json | "
                "read_only=\"false\" for what was created and by whom; current resources: "
                "`sudo /opt/security-monitoring/aws_key_containment.py inventory` on service."
            ),
        },
        "startsAt": now.isoformat(),
        "endsAt": (now + dt.timedelta(hours=2)).isoformat(),
    }]
    req = urllib.request.Request(f"{ALERTMANAGER}/api/v2/alerts", data=json.dumps(alert).encode(),
                                 headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        log(f"raised AwsCostAlert ({'test' if test else 'real'}) for {msg.get('MessageId')}: HTTP {r.status}")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        pass

    def _reply(self, code):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_GET(self):
        self._reply(404)

    def do_POST(self):
        if self.path != PATH:
            self._reply(404)
            return
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 256 * 1024)
            msg = json.loads(self.rfile.read(length))
        except (ValueError, TypeError):
            self._reply(400)
            return
        ok, why = verify(msg)
        if not ok:
            log(f"rejected message: {why}")
            self._reply(403)
            return
        kind = msg.get("Type")
        try:
            if kind == "SubscriptionConfirmation":
                url = msg.get("SubscribeURL", "")
                if not SUBSCRIBE_URL_RE.match(url):
                    self._reply(403)
                    return
                with urllib.request.urlopen(url, timeout=10) as r:
                    log(f"confirmed subscription to {msg['TopicArn']}: HTTP {r.status}")
            elif kind == "Notification":
                raise_alert(msg)
            else:
                log(f"ignored {kind}")
        except Exception as e:  # noqa: BLE001 -- SNS retries on a 5xx
            log(f"error handling {kind}: {type(e).__name__}: {e}")
            self._reply(500)
            return
        self._reply(200)


def main():
    host, port = LISTEN.rsplit(":", 1)
    log(f"sns_receiver listening on {LISTEN}, topic {TOPIC_ARN}")
    ThreadingHTTPServer((host, int(port)), Handler).serve_forever()


if __name__ == "__main__":
    sys.exit(main())
