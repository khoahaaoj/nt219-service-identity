# NT219 · Topic 26: cryptographic service identity for cloud-native services

Team: Hà Nhật Khoa, Nguyễn Tấn Dũng.

Three services, Order, Inventory and Billing, run on k3s. Order may read stock record S01. Billing has a valid identity but may not read it.

Problem, schedule, tasks and shared rules: [KE_HOACH_GAP.md](KE_HOACH_GAP.md). Submitted proposal: [25520854_25520368.pdf](25520854_25520368.pdf).

## Order of work

Move to the next gate only when the previous one has a real log.

- G0: Inventory reads the caller's SPIFFE ID over mTLS.
- G1: OPA decides, Inventory enforces. If OPA fails, the call is refused.
- G2: Vault Transit, and S01 encrypted with AES-256-GCM.
- G3: issue, rotate and revoke certificates.
- G4: Order calls on behalf of a user (F8, RFC 8693).
- G5: measure p50/p95 and write the report.

## Run

You need Linux with Docker and [k3s](https://docs.k3s.io/quick-start).

```bash
deploy/up.sh      # build, deploy SPIRE and Vault, issue SPIFFE IDs, deploy Order, Inventory, Billing
tests/ts01.sh     # identity survives new pods and IPs, a caller without an SVID is refused
tests/ts03.sh     # Billing is denied, forged headers do not get through, a dead OPA means denied
tests/ts04.sh     # edited or swapped ciphertext, Billing asking to unwrap, a sealed Vault
```

Each run is saved in `evidence/`. Tests that need no cluster:

```bash
python3 -m venv .venv && .venv/bin/pip install -r services/inventory/requirements.txt pytest
.venv/bin/pytest services/inventory
opa test policies
```

Every pod has an Envoy that holds the SVID and speaks mTLS. Inventory asks an OPA in the same pod. Order and Billing are placeholder containers for now, so the scripts have something to call from.

## Vault

Each record has its own DEK and is encrypted with AES-256-GCM. The KEK `inventory-kek` stays in Vault Transit and cannot be exported. Inventory's Envoy opens mTLS to Vault with its SVID, and Vault issues a token only to `spiffe://shop.test/inventory`.

- **The unseal key and root token** are in `~/.config/nt219/vault-init.json`, outside the repo. Losing this file means losing the KEK, and with it the data.
- **Run `deploy/vault.sh` again** after a reboot, because Vault seals itself, or after the SPIRE CA has rotated, because Vault keeps its own copy of the trust bundle. If you forget, Inventory returns 503 and reveals nothing.
- **The SPIRE CA** lives 24 hours by default. The next CA joins the bundle from hour 12 and starts signing from hour 20 (source of 1.17.0: [slot.go](https://github.com/spiffe/spire/blob/v1.17.0/pkg/server/ca/manager/slot.go), [lifetime.go](https://github.com/spiffe/spire/blob/v1.17.0/pkg/server/ca/lifetime.go)). Running `vault.sh` between those two points avoids any interruption.
- **Common Name:** Vault Cert Auth uses the CN as the alias name and fails when it is empty, and default SVIDs have an empty CN. The SPIRE entries therefore carry a DNS name, which SPIRE copies into the CN. Access is still decided by the URI SAN, never by the CN.
- **Limits:** one unseal key held by one person; the audit log goes to the pod's stdout, so it is lost with the pod; the Vault token is a bearer token that lives 15 minutes in the app's memory.

## Inventory API

```text
GET /inventory/S01 → 200 → {"sku": "S01", "quantity": 7}
```

## Rules

- One branch per task. The other person reviews before it is merged into `main`.
- Docstrings, comments, commit messages and pull requests are in English.
- Never commit private keys, tokens or secrets.
- Write "tested" or "measured" only when there is a real log.
