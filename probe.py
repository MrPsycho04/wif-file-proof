#!/usr/bin/env python3
"""Prove that gha-creds-*.json is a self-contained credential.

Runs against the real GitHub OIDC endpoint. No mocks, no Google Cloud project.

  python3 probe.py             positive: exchange the inlined bearer for an OIDC JWT
  python3 probe.py --negative  corrupt the bearer, assert hop 1 fails
"""
import base64
import glob
import json
import sys
import urllib.error
import urllib.parse
import urllib.request

OIDC_HEADER = "Authorization"


def find() -> str:
    hits = sorted(glob.glob("gha-creds-*.json"))
    if not hits:
        sys.exit("FAIL: no gha-creds-*.json in the workspace")
    return hits[0]


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def hop1(doc: dict) -> str:
    """Exchange the inlined bearer for a GitHub OIDC JWT."""
    src = doc["credential_source"]
    url = src["url"] + "&audience=" + urllib.parse.quote(doc["audience"])
    req = urllib.request.Request(url, headers={OIDC_HEADER: src["headers"][OIDC_HEADER]})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)["value"]


def decode(jwt: str) -> dict:
    payload = jwt.split(".")[1]
    payload += "=" * (-len(payload) % 4)
    return json.loads(base64.urlsafe_b64decode(payload))


def positive() -> int:
    path = find()
    doc = load(path)
    src = doc["credential_source"]
    auth = src["headers"][OIDC_HEADER]

    print(f"file                  : {path}")
    print(f"type                  : {doc['type']}")
    print(f"audience              : {doc['audience']}")
    print(f"token url             : {src['url'].split('?')[0]}")
    print(f"authorization         : {auth[:11]}... (len={len(auth)})")
    print(f"impersonation url     : {doc['service_account_impersonation_url']}")
    print()

    # The load-bearing assertion: a literal bearer, not a ${VAR} reference.
    assert auth.lower().startswith("bearer "), "no bearer in the file"
    assert "ACTIONS_ID_TOKEN_REQUEST_TOKEN" not in auth, (
        "the bearer is a placeholder, not inlined — claim would be wrong"
    )
    print("CHECK inlined bearer  : PASS (literal value, not a variable reference)")

    jwt = hop1(doc)
    claims = decode(jwt)
    print(f"CHECK hop 1 (real)    : PASS  jwt_len={len(jwt)}")
    print(f"  iss                 : {claims.get('iss')}")
    print(f"  repository          : {claims.get('repository')}")
    print(f"  event_name          : {claims.get('event_name')}")
    print(f"  ref                 : {claims.get('ref')}")
    print()
    print("The OIDC token above was obtained using ONLY the contents of the file.")
    print("No environment variable other than the file path was read.")
    return 0


def negative() -> int:
    path = find()
    doc = load(path)
    auth = doc["credential_source"]["headers"][OIDC_HEADER]
    doc["credential_source"]["headers"][OIDC_HEADER] = auth[:-1] + (
        "A" if auth[-1] != "A" else "B"
    )

    with open("gha-creds-corrupted.json", "w", encoding="utf-8") as fh:
        json.dump(doc, fh)

    try:
        hop1(doc)
    except urllib.error.HTTPError as exc:
        print(f"CHECK negative        : PASS  hop 1 rejected the corrupted bearer ({exc.code})")
        return 0
    except Exception as exc:  # noqa: BLE001
        print(f"CHECK negative        : PASS  hop 1 failed ({type(exc).__name__})")
        return 0

    print("CHECK negative        : FAIL  a JWT was issued from a corrupted file")
    print("The inlined bearer is not load-bearing. The claim is wrong.")
    return 1


if __name__ == "__main__":
    raise SystemExit(negative() if "--negative" in sys.argv else positive())
