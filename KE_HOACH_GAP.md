# Project plan, 26 Dec to 3 Jan

Topic 26: cryptographic service identity for cloud-native services. Team: Hà Nhật Khoa, Nguyễn Tấn Dũng. The proposal we submitted: [25520854_25520368.pdf](25520854_25520368.pdf).

**Dũng, start here:** read sections 1 to 3, about 5 minutes. Then go to [Dũng's tasks](#6-dũngs-tasks) and begin with D1.

| Section | What it answers |
|---|---|
| [1. The problem](#1-the-problem) | What are we proving? |
| [2. How it works](#2-how-it-works) | What happens when Order reads the stock? |
| [3. Where we are](#3-where-we-are) | What is done, what is next? |
| [4. Schedule](#4-schedule) | Who does what each day? |
| [5. Shared rules](#5-shared-rules) | Names, ports, status codes we both must follow |
| [6. Dũng's tasks](#6-dũngs-tasks) | D1 to D4, with prompts |
| [7. Khoa's tasks](#7-khoas-tasks) | K1 to K4, with prompts |
| [8. What we hand in](#8-what-we-hand-in) | Final checklist |

## 1. The problem

A small shop runs three services on one Kubernetes cluster (k3s):

| Service | Role |
|---|---|
| **Inventory** | Holds the stock. Record `S01` has quantity 7. This is what we protect. |
| **Order** | May read `S01`. |
| **Billing** | A real, valid service, but it must **not** read the stock. We use it as the attacker. |

Many systems trust any caller inside the internal network. That fails here for two reasons:

- Pods restart all the time and get new IP addresses, so an IP says nothing about who is calling.
- If one pod is taken over, it can call every other service as if it were trusted.

So Inventory must answer three questions before it returns the number 7:

1. **Who is calling?** Proven by a certificate, not by an IP.
2. **Is this caller allowed to do this?** A valid identity is not a permission.
3. **For whom?** When Order asks on behalf of a user, that user's rights count too.

The stock is also encrypted on disk, so stealing the file is not enough.

### Before and after

We build an insecure version first (the *baseline*) and run the same calls on both, so the report can show the difference.

| Call | Baseline | Final version |
|---|---|---|
| Order reads `S01` for user **An** | 200, quantity 7 | 200, quantity 7 |
| Order reads `S01` for user **Bình** (only allowed `S02`) | 200, quantity 7 | 403, denied by OPA |
| Order reads `S01` for user **Chi** (may only create orders) | 200, quantity 7 | Stopped at the STS, Inventory is never called |
| Billing reads `S01` | 200, quantity 7 | Denied |

These are the expected results. Section 3 shows which ones we have already measured.

### Threats we test

| ID | What can go wrong | What stops it | Test | Status |
|---|---|---|---|---|
| T1 | A pod is trusted because of its IP | mTLS with a certificate per service | TS-01 | Passed |
| T2 | A long-lived secret leaks | Certificates that live 1 hour and renew themselves | TS-02 | To do (K4) |
| T3 | A valid service does more than it should | OPA, deny by default | TS-03 | Passed |
| T4 | Another service uses our key, or someone edits the stored data | Vault and AES-256-GCM | TS-04 | Passed |
| T5 | A revoked service can still get in | Short lifetime, plus an OPA rule that blocks at once | TS-05 | To do (K4) |
| T6 | A certificate or token is stolen and used elsewhere | mTLS proves key ownership, and the token is tied to one certificate | TS-06 | To do (D3) |
| T7 | Order uses more rights than the user has | Token exchange that narrows the rights | TS-07 | To do (K3, D2, D3) |

T1 to T6 are in the proposal. T7 was listed there as an extension.

## 2. How it works

```text
              SPIRE agent (same node)
      ┌───────────────┴──────────────┐
      │ SVID, Unix socket            │ SVID, Unix socket
┌─ Order pod ──────┐          ┌─ Inventory pod ───────────────┐
│     ▼            │          │      ▼                        │
│   Envoy ─────────┼── mTLS ─►│    Envoy ─────► app ──► OPA   │
│     ▲            │          │      │ ▲        │ │           │
│     │ :9000      │          │      │ └─ :9002 ┘ ▼           │
│    app           │          │      │    SQLite (encrypted)  │
└──────────────────┘          └──────┼────────────────────────┘
                                     │ mTLS with Inventory's SVID
                                     ▼
                                   Vault (master key)
```

| Part | Its one job |
|---|---|
| **SPIRE** | Gives each service a short-lived certificate, called an **SVID**. The name inside looks like `spiffe://shop.test/order`. |
| **Envoy** | Sits next to each app. Holds the SVID, does mTLS, and tells the app who called. The apps contain no TLS code. |
| **OPA** | Answers yes or no: may this caller do this? |
| **Vault** | Keeps the master key and never releases it. It only unwraps data keys for Inventory. |

**One read, step by step**

1. The Order app calls its own Envoy at `127.0.0.1:9000`.
2. The two Envoys check each other's SVID over TLS 1.3.
3. Inventory's Envoy writes the caller's name into the `x-forwarded-client-cert` header (XFCC). It removes any copy sent from outside.
4. The Inventory app asks OPA. If the answer is no, or OPA is down, it stops with 403.
5. The app reads the encrypted record and asks Vault to unwrap the data key, through Envoy at `127.0.0.1:9002`.
6. The app decrypts the record and returns 7.

Decryption happens only after OPA says yes. Billing stops at step 4 and never gets near a key.

**When Order acts for a user** (delegation, called F8 in our notes, not built yet)

1. The user sends Order a login token.
2. Order gives that token to the **STS**, a small token service, and gets a new one back. The new token says "user An, through Order, may read the inventory". It lives 5 minutes and is only valid at Inventory.
3. Order calls Inventory with the new token. Inventory checks the token, checks that it really came from Order, then asks OPA about the user as well.

## 3. Where we are

As of the evening of 26 Dec. A gate counts as passed only when its log from the real cluster is in `evidence/`.

| Gate | Question | Status |
|---|---|---|
| G0 | Does Inventory know who is calling? | **Passed** |
| G1 | Are callers without permission refused? | **Passed** |
| G2 | Is the stock encrypted, with the key in Vault? | **Passed** |
| G3 | How long do issuing, renewing and revoking take? | Not started |
| G4 | Does Inventory tell An, Bình and Chi apart? | Not started |
| G5 | How fast is it, and is the report done? | Not started |

The code is in two pull requests, not on `main` yet:

1. [PR 1](https://github.com/khoahaaoj/nt219-service-identity/pull/1): G0 and G1. Merge it first, with **Create a merge commit**.
2. [PR 2](https://github.com/khoahaaoj/nt219-service-identity/pull/2): G2, built on top of PR 1. Merge it second.

Order and Billing are still placeholder containers. D1 replaces them, and then TS-01, TS-03 and TS-04 must be run again.

## 4. Schedule

Every evening: merge into `main` and run everything again on the cluster.

| Day | Khoa | Dũng | Must be true that evening |
|---|---|---|---|
| **Sat 26 Dec** | K1 ✅ K2 ✅ | D1: Order, Billing, baseline | Order gets 200, Billing gets 403 |
| **Sun 27 Dec** | Review D1, start K3 | D2: test users, STS, unit tests | The STS issues a token in the unit tests |
| **Mon 28 Dec** | K3: check the token in Inventory | D2: STS on the cluster, Order exchanges tokens | Order calls Inventory with a delegated token |
| **Tue 29 Dec** | K3: tie the token to the certificate | D3: the same on the STS side | An 200, Bình 403, Chi stopped at the STS |
| **Wed 30 Dec** | K4: TS-02 and TS-05 | D3: TS-06 and TS-07 | **G3 and G4 passed.** Code freeze |
| **Thu 31 Dec** | Report: architecture, data flows, key table, P1 against P2 | D4: latency, charts, traceability table | Every report section has a draft |
| **Fri 1 Jan** | Buffer | Buffer | |
| **Sat 2 Jan** | Slides, rebuild Dũng's part from the README | Record the demo, rebuild Khoa's part from the README | Each can explain the other's part |
| **Sun 3 Jan** | Finish report and slides | Finish repo, numbers, video | Ready to hand in |

3 Jan is our own deadline, not an official one. If we fall behind, keep this order: G4 without certificate binding, G4 with it, G3, then measurements. Do not skip a gate.

## 5. Shared rules

Tell the other person before changing anything here.

### Names and ports

| Item | Value |
|---|---|
| Trust domain, namespace | `shop.test`, `shop` (baseline: `shop-baseline`) |
| ServiceAccounts | `order`, `inventory`, `billing`, `sts` |
| Identity | `spiffe://shop.test/<service>` |
| App | listens on `127.0.0.1:8080` only |
| Envoy, incoming | port `8443`, TLS 1.3, uses `deploy/envoy/inbound.yaml` |
| Envoy, outgoing | `127.0.0.1:9000` to Inventory, `9001` to the STS (add in D2), `9002` to Vault (Inventory only) |
| Image | `shop-<service>:dev`, built by `deploy/up.sh` from `services/<service>/Dockerfile` |

### APIs

| Service | Endpoint | Note |
|---|---|---|
| Inventory | `GET /inventory/{sku}` | Returns `{"sku":"S01","quantity":7}` |
| Order | `GET /stock/{sku}` | User token in `Authorization: Bearer <token>` |
| Billing | `GET /try/{sku}` | Calls Inventory as itself |
| STS | `POST /token` | Form body, RFC 8693 |

| Inventory status | Meaning |
|---|---|
| 200 | Allowed |
| 401 | Unknown caller or bad token |
| 403 | Known caller, not allowed, or OPA is down |
| 404 | Unknown product |
| 500 | The stored record was changed |
| 503 | Vault cannot be used |

### Inventory modes (`AUTH_MODE`)

| Value | Checks | Status |
|---|---|---|
| `baseline` | Nothing. For comparison only | Ready |
| `service` | Certificate and OPA | Ready |
| `bearer` | Also the user token | K3 |
| `cnf` | Also that the token belongs to the caller's certificate. **Final version** | K3 |

If the variable is missing, the app refuses to start.

### Test users

| User | Token scope | May read |
|---|---|---|
| An | `order:create inventory:read` | `S01` |
| Bình | `order:create inventory:read` | `S02` only |
| Chi | `order:create` | nothing |

### Logs and OPA

- Every call carries `X-Request-ID`.
- Each app prints one JSON line per request with `request_id, service, caller, subject, sku, status, decision_id`. Never log tokens or keys.
- OPA input: `{"caller", "action": "read", "resource": "S01", "subject", "scope"}`. The last two are present only after the token was checked.

### Working rules

- One branch and one pull request per task. The other person reviews before the merge.
- Docstrings, comments, commit messages and pull requests are in English.
- Never commit keys, tokens or secrets.
- Write "tested" or "measured" only when the log is in `evidence/`.
- Each machine creates its own Vault key file at `~/.config/nt219/vault-init.json`. Do not send or commit it.
- After a reboot, or when the cluster has run for more than 20 hours, run `deploy/vault.sh` before testing. Otherwise Inventory returns 503.

## 6. Dũng's tasks

Each task has a goal, a "done when" list, and a prompt to paste into Claude. Click **Prompt** to open it.

You need Linux with Docker and k3s, as described in the README. First, after PR 1 and PR 2 are merged:

```bash
git switch main && git pull
```

```bash
deploy/up.sh
```

### D1. Order, Billing and the baseline

**Goal:** replace the two placeholder containers with real services, and build the insecure version we compare against.

**Good to know**

- In `deploy/shop/order.yaml` and `billing.yaml`, change only the `app` container: use your image and remove the `sleep` command. Keep the name `app` and keep Python in the image, because the scripts in `tests/` run inside it.
- The Inventory image listens on `127.0.0.1`. The baseline has no Envoy, so its manifest must start the app on `0.0.0.0`.
- Put the baseline in its own folder, for example `deploy/baseline/`. `deploy/up.sh` applies everything in `deploy/shop/`.

**Done when**

- [ ] In the baseline, Order and Billing both read `S01` = 7, with the log in `evidence/baseline/`.
- [ ] In the secure version, Order gets 200 and Billing gets 403.
- [ ] `tests/ts01.sh`, `tests/ts03.sh` and `tests/ts04.sh` pass again with the real services.
- [ ] Unit tests pass.

<details>
<summary><b>Prompt</b></summary>

```text
Read README.md and KE_HOACH_GAP.md. We are short on time: write the code directly and explain briefly afterwards, in Vietnamese. Docstrings, comments, commits and PRs are in English.
Branch: dung/order-billing. Write services/order and services/billing with FastAPI and httpx, following section 5, each with a Dockerfile, X-Request-ID and JSON logs. Read INVENTORY_URL from the environment, set a timeout, and pass Inventory's error status back to the caller.
Write the baseline manifest in namespace shop-baseline: plain HTTP, no Envoy, Inventory with AUTH_MODE=baseline listening on 0.0.0.0. Add pytest tests that use a fake Inventory.
Put the new images into deploy/shop/order.yaml and billing.yaml. Keep the container name "app" and keep Python in the image.
Run it for real and save the output in evidence/baseline/: Order and Billing must both read S01 = 7. Then run tests/ts01.sh, ts03.sh and ts04.sh again.
```

</details>

### D2. Test users and the STS

**Goal:** Order swaps the user's token for a narrower one before it calls Inventory.

**Good to know**

- SPIRE already has an entry for `sts`.
- Give the STS an Envoy with `deploy/envoy/inbound.yaml`, and add a `127.0.0.1:9001` listener to `deploy/envoy/outbound.yaml`.
- `deploy/up.sh` lists the services it restarts and waits for. Add `sts` there.

**Done when**

- [ ] An and Bình get a delegated token. Chi gets `invalid_scope`.
- [ ] A caller other than Order gets `invalid_client`.
- [ ] If the exchange fails, Order stops and does not call Inventory.
- [ ] Every refusal has a unit test.

<details>
<summary><b>Prompt</b></summary>

```text
Read KE_HOACH_GAP.md. Branch: dung/sts. Write the code directly with FastAPI, PyJWT and cryptography. Do not implement any cryptographic primitive yourself. Explain in Vietnamese; docstrings, comments, commits and PRs are in English.
Mock IdP: a script that issues ES256 tokens for an, binh and chi. iss=https://idp.shop.test, sub=user:<name>, aud=spiffe://shop.test/order, valid for 10 minutes. An and Binh have scope "order:create inventory:read", Chi only has "order:create".
STS: POST /token with a form body, behind Envoy mTLS, taking the caller's ID from XFCC. Check in this order:
(1) the caller is spiffe://shop.test/order, otherwise invalid_client;
(2) grant_type is urn:ietf:params:oauth:grant-type:token-exchange and subject_token_type is urn:ietf:params:oauth:token-type:access_token, otherwise invalid_request;
(3) subject_token is ES256 only, with the right iss and aud, not expired and without act, otherwise invalid_request;
(4) audience is spiffe://shop.test/inventory, otherwise invalid_target;
(5) granted scope = requested scope ∩ user scope ∩ scope Order may have, asking OPA. Empty means invalid_scope. If OPA fails, refuse.
Issued token: header typ=at+jwt, alg=ES256, kid. Claims iss=https://sts.shop.test, sub=user:an, aud=spiffe://shop.test/inventory, client_id and act.sub=spiffe://shop.test/order, scope, iat, exp in 5 minutes, jti. The response has access_token, issued_token_type, token_type=Bearer, expires_in, and the header Cache-Control: no-store.
The IdP and the STS use two different signing keys, created at deploy time, loaded from Kubernetes Secrets, never committed. Give the STS public JWKS to Inventory through a ConfigMap. Never log a token.
Change Order: when it has a user token, exchange it first, then call Inventory. If the exchange fails, stop and do not call Inventory. Add pytest tests for every refusal.
References: RFC 8693 sections 2 and 4.1, RFC 9068 section 2, RFC 8725 section 3.
```

</details>

### D3. Tie the token to the certificate, TS-06 and TS-07

**Goal:** a stolen token must be useless to anyone who does not hold Order's certificate.

**Good to know**

- All Order pods on one machine share one certificate (seen in TS-01). To get a different certificate with the same identity for TS-06, create a second SPIRE entry with the same SPIFFE ID and another selector.
- Order's certificate renews itself. After a renewal the old token no longer matches, so Order must exchange again.

**Done when**

- [ ] TS-07: An 200, Bình 403, Chi stopped at the STS. In `service` mode all three succeed, which is our comparison.
- [ ] TS-06: a stolen token gets 401 in `cnf` mode, and works in `bearer` mode for a pod with Order's identity but another certificate.
- [ ] Logs are in `evidence/ts06/` and `evidence/ts07/`, without any token in them.

<details>
<summary><b>Prompt</b></summary>

```text
Read KE_HOACH_GAP.md, services/sts and services/order. Branch: dung/cnf-ts07. Explain in Vietnamese; docstrings, comments, commits and PRs are in English.
Add cnf.x5t#S256 to the STS token (RFC 8705 section 3.1): take the hex SHA-256 Hash of Order's certificate from XFCC and convert it to base64url without padding. When Order receives 401 invalid_token, it exchanges the token once more and retries. If the second call also fails, it returns the error.
Write tests/ts07.sh and run it with AUTH_MODE=service, bearer and cnf: An 200, Binh 403 from OPA, Chi stopped at the STS. In service mode all three can read; that is the comparison.
Write tests/ts06.sh: (a) a certificate without its private key, and a certificate from a foreign trust domain; (b) Billing uses Order's token and gets 401; a pod with Order's SPIFFE ID but another certificate reuses the token and gets 401; the same case in bearer mode gets through.
Save the results in evidence/ts06 and evidence/ts07. Write masked claims only, never a token.
```

</details>

### D4. Measurements and the traceability table

**Goal:** show what the security costs in time, and link every threat to its proof.

**Done when**

- [ ] A CSV and a chart with p50, p95 and error rate for all four modes.
- [ ] `report/traceability.md` links T1 to T7 to a requirement, a mechanism, a test and a log. Rows without a log say "not verified".

<details>
<summary><b>Prompt</b></summary>

```text
Read KE_HOACH_GAP.md and evidence/. Branch: dung/measure. Explain in Vietnamese; docstrings, comments, commits and PRs are in English.
Use k6 to measure Order reading S01 in four versions: baseline, service, bearer, cnf. Same machine, same concurrency, 3 rounds of 100 requests after warm-up. Measure the token exchange separately. Export CSV, compute p50, p95 and error rate, draw a chart, and record the machine and software versions.
Write report/traceability.md: T1 to T7, SR, CR, mechanism, TS, result, path to the evidence. Rows without a log say "not verified", including the JWT-SVID replay of TS-06.
```

</details>

## 7. Khoa's tasks

### K1 and K2. Done on 26 Dec

| Test | What it showed | Checks |
|---|---|---|
| TS-01 | Order is recognised after its pods and IPs change. A pod without an SVID cannot connect. | 16 passed, 0 failed |
| TS-03 | Billing gets 403, even with a forged header. When OPA is killed, Order is refused too. | 18 passed, 0 failed |
| TS-04 | Changing one bit, swapping two records, or Billing asking Vault for the key all fail. | 25 passed, 0 failed |

The logs come with PR 2, in `evidence/ts01/`, `evidence/ts03/` and `evidence/ts04/`.

### K3. Check the delegated token in Inventory

**Goal:** Inventory accepts a token only if every check passes, and never falls back to Order's own rights.

**Done when**

- [ ] Each of these gets 401: wrong type, `alg` none, HS256, bad signature, wrong issuer, wrong audience, expired, missing scope, token of another caller, missing or wrong `cnf`.
- [ ] OPA also looks at the user and the scope.

<details>
<summary><b>Prompt</b></summary>

```text
Read KE_HOACH_GAP.md, section 8 of PHAN_BIEN_VA_KE_HOACH_DE_TAI_26.md (only on Khoa's machine) and services/inventory. Branch: khoa/g4-verify. Write the code directly. Explain in Vietnamese; docstrings, comments, commits and PRs are in English.
Write verify_delegated_token with PyJWT, in the order given in section 8. AUTH_MODE=bearer skips the cnf step. AUTH_MODE=cnf requires cnf.x5t#S256 to match the Hash in XFCC. Any failed step returns 401 invalid_token, does not ask OPA, and does not fall back to Order's own rights. Extend the OPA policy to check subject and scope.
pytest cases: wrong typ, alg none, HS256 signed with the public key, bad signature, wrong iss, wrong aud, expired, missing scope, act.sub different from the channel, missing cnf, wrong cnf. Create test keys at run time, never commit them.
```

</details>

### K4. Credential lifetime, TS-02 and TS-05

**Goal:** measure how fast a service gets its certificate, renews it, and loses access after it is revoked.

**Done when**

- [ ] No static secret found in the repo, images or manifests.
- [ ] An expired certificate is refused.
- [ ] CSV files with at least 5 runs of each measurement are in `evidence/ts02/` and `evidence/ts05/`.

<details>
<summary><b>Prompt</b></summary>

```text
Read KE_HOACH_GAP.md and deploy/. Branch: khoa/g3-lifecycle. Write the scripts directly. Explain in Vietnamese; docstrings, comments, commits and PRs are in English.
TS-02: scan the repo, images and manifests for static secrets. Let an SVID expire and call again. Measure how long the first SVID takes when a pod starts and how long a renewal takes with a short TTL, and record the serial before and after.
TS-05: delete the registration entries of Billing and of Order. Measure the time from deletion to the first refusal in two ways: waiting for the SVID to expire, and blocking at once with an OPA rule. Include connections that are already open.
At least 5 runs per measurement. Export CSV with timestamps to evidence/ts02 and evidence/ts05. The script must recreate the deleted entries at the end.
```

</details>

## 8. What we hand in

From section 10 of the proposal:

| Item | Owner |
|---|---|
| Report, including the P1 against P2 comparison | Both |
| Repository with Dockerfiles, k3s manifests and a rebuild guide | Both |
| Tests that should pass and attacks that should fail, with logs | Both |
| Benchmark CSV and traceability table | Dũng (D4) |
| Short runbook: add a service, rotate a certificate, react to a compromised service | **Nobody yet** |

### What changed since the proposal

These are our own choices. The report must say so.

- We run six tracks: A, B, C, E, F and H. The proposal listed F (delegation) as an extension.
- We added Envoy next to each app. The proposal does not mention it. The report must cover the risk that the app trusts a header written by Envoy.
- Inventory does not accept JWT-SVIDs, so the JWT-SVID replay in TS-06 stays in the table as "not verified". We test replay with the delegated token instead.

### Codes used in this file

| Code | Meaning |
|---|---|
| K1 to K4, D1 to D4 | Tasks of Khoa and Dũng. In the proposal, K1 to K3 are the attackers. |
| G0 to G5 | Our own checkpoints, in order. Not the "Track G" of the assignment. |
| TS-01 to TS-07 | Test scenarios. TS-01 to TS-06 come from the proposal. |
| T1 to T7 | Threats |

References: [RFC 8693](https://www.rfc-editor.org/rfc/rfc8693.html) token exchange, [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705.html) certificate-bound tokens, [RFC 9068](https://www.rfc-editor.org/rfc/rfc9068.html) access token format, [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725.html) JWT best practices.
