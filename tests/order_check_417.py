"""Child process for test_next417: prints the shared-hostkey finding order (made-up data)."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import json
from scanengine import sharedkey

KEY = "ssh-ed25519 SHA256:7Wq0dXbN3vYp4m2s9LkQ1hJ8cR6tU5zA0eF3gH2iJkM"
RSA = "ssh-rsa SHA256:Zx9yW8vU7tS6rQ5pO4nM3lK2jI1hG0fE9dC8bA7z6Yw"
ECDSA = "ecdsa-sha2-nistp256 SHA256:AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdEFG"

def dev(ip, name, keys):
    return {"id": ip, "ips": [ip], "macs": [],
            "names": {"netbios": name, "rdp": None, "tls": []}, "ports": [],
            "ssh": [{"port": 22, "software": "OpenSSH_9.0", "fail": [], "warn": 0,
                     "cves": [], "fingerprints": list(keys)}],
            "fragile": False, "evidence": []}

devices = [
    dev("192.0.2.5", "HUB", (KEY, RSA, ECDSA)),
    dev("192.0.2.7", "CAM01", (KEY,)),
    dev("192.0.2.9", "ADMIN", (RSA,)),
    dev("192.0.2.11", "FILE01", (ECDSA,)),
]
got = [f for f in sharedkey.apply([], devices)
       if str(f.get("rule") or "").startswith("ssh-shared-hostkey")]
print(json.dumps([(f["rule"], [d["id"] for d in f["devices"]]) for f in got]))
