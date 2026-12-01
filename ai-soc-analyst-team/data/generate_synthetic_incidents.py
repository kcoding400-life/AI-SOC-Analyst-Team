"""
Generates 100 synthetic incidents across the 8 required categories, written
to data/synthetic_incidents.json. Deterministic (seeded) so the dataset is
reproducible for evaluation runs.

Usage:
    python data/generate_synthetic_incidents.py
"""
import json
import random
import uuid
from datetime import datetime, timedelta
from pathlib import Path

random.seed(42)

CATEGORIES = [
    "password_spraying",
    "brute_force",
    "phishing",
    "credential_theft",
    "privilege_escalation",
    "powershell_abuse",
    "data_exfiltration",
    "malware_execution",
]

_TEMPLATES = {
    "password_spraying": "Multiple failed logins for {count} distinct accounts "
                          "from source IP {ip} within a 10-minute window.",
    "brute_force": "{count} consecutive failed login attempts for account "
                    "'{user}' from {ip}.",
    "phishing": "User '{user}' clicked a link in an email from spoofed domain "
                "{domain}; credential-harvesting page detected.",
    "credential_theft": "LSASS memory access detected by process {proc} on "
                         "host {host}, consistent with credential dumping.",
    "privilege_escalation": "Account '{user}' added to Domain Admins group "
                             "by non-admin process on {host}.",
    "powershell_abuse": "Encoded PowerShell command executed on {host}: "
                         "base64 payload decoded to a download-and-execute pattern.",
    "data_exfiltration": "Large outbound transfer ({size} MB) from {host} to "
                         "external IP {ip} over non-standard port.",
    "malware_execution": "Known-bad hash {hash} executed as {proc} on {host}.",
}


def _rand_ip() -> str:
    return ".".join(str(random.randint(1, 254)) for _ in range(4))


def _rand_hash() -> str:
    return "".join(random.choices("0123456789abcdef", k=64))


def _build_alert(category: str, idx: int) -> dict:
    template = _TEMPLATES[category]
    description = template.format(
        count=random.randint(5, 200),
        ip=_rand_ip(),
        user=f"user{random.randint(1, 999)}",
        domain=f"secure-login-{random.randint(100,999)}.com",
        proc=random.choice(["powershell.exe", "rundll32.exe", "mshta.exe", "svchost.exe"]),
        host=f"WKSTN-{random.randint(1000,9999)}",
        size=random.randint(50, 5000),
        hash=_rand_hash(),
    )
    received_at = datetime.utcnow() - timedelta(
        days=random.randint(0, 90), hours=random.randint(0, 23)
    )
    return {
        "id": str(uuid.uuid4()),
        "source": random.choice(["edr", "splunk", "sentinel", "crowdstrike"]),
        "attack_category_label": category,  # ground truth for evaluation
        "raw_payload": {"description": description, "idx": idx},
        "log_snippets": [description],
        "received_at": received_at.isoformat() + "Z",
    }


def generate(n: int = 100) -> list[dict]:
    per_category = n // len(CATEGORIES)
    remainder = n - per_category * len(CATEGORIES)
    incidents = []
    idx = 0
    for i, category in enumerate(CATEGORIES):
        count = per_category + (1 if i < remainder else 0)
        for _ in range(count):
            incidents.append(_build_alert(category, idx))
            idx += 1
    random.shuffle(incidents)
    return incidents


if __name__ == "__main__":
    incidents = generate(100)
    out_path = Path(__file__).parent / "synthetic_incidents.json"
    out_path.write_text(json.dumps(incidents, indent=2))
    print(f"Wrote {len(incidents)} synthetic incidents to {out_path}")
