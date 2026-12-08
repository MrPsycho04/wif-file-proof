# wif-file-proof

Shows that `google-github-actions/auth` writes a **self-contained** Workload
Identity Federation credential file into `$GITHUB_WORKSPACE`, containing an
**inlined** bearer token that authenticates against the real GitHub OIDC
endpoint.

No Google Cloud project. No service account. No mocks. The WIF provider in the
workflow is deliberately bogus, and that is the point.

## Why a bogus provider still works

`auth/src/main.ts:144-147`:

```
// Always write the credentials file first, before trying to generate
// tokens. This will ensure the file is written even if token generation
// fails, which means continue-on-error actions will still have the file
// available.
```

The file is written before the STS exchange. So the exchange can fail — it does
here — and the file is still on disk, complete, with a live bearer in it.

## What the run proves

| Check | What it establishes |
|---|---|
| `ls -l gha-creds-*.json` | the file lands in the workspace root, at `gha-creds-[a-z0-9]{16}.json` (`auth/src/utils.ts:148-150`) |
| `GOOGLE_APPLICATION_CREDENTIALS` printed | the path is exported into the environment of every later step |
| `authorization : Bearer eyJ... (len=N)` | the bearer is a **literal**, not an `ACTIONS_ID_TOKEN_REQUEST_TOKEN` placeholder |
| `hop 1 (real) : PASS` | that literal authenticates against GitHub's real OIDC endpoint and returns a signed JWT |
| JWT claims printed | the token is genuinely issued by GitHub for this repo and this run |
| `negative : PASS` | flipping one character breaks hop 1, so the value is load-bearing, not decorative |

The last row matters most. It is the difference between "there is a file" and
"the file is the credential."

## What it does not prove

That Google STS accepts the JWT for a real provider, and that IAM Credentials
will mint a `cloud-platform` token. Both need a real WIF provider and service
account. Hop 2 and hop 3 are not attempted here, because the provider is fake
and the failure would be uninformative.

This repository closes the hop-1 question and the "is the file self-contained"
question. It does not close hop 2 and hop 3.

## Reproduce

Fork or clone, then Actions → `wif-file-proof` → Run workflow. No configuration.
Nothing is printed in full: the bearer is truncated to a prefix and a length, and
the JWT is decoded to claims only.
