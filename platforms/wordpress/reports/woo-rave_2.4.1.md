# Vulnerability Scan Report — `woo-rave` v2.4.1

- Generated: 2026-08-10 10:42:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `aa16bc349b14718b3064af2d8448147f05310422d5983596b9ed54384cb52a83`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gateway-flutterwave.php:191` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:tbz_wc_rave_gateway`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler verify_flutterwave_transaction() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-gateway-flutterwave.php:194` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:tbz_wc_rave_webhook`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler process_webhooks() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 AUTH_BYPASS — `includes/class-wc-gateway-flutterwave.php:452` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `secret compared with == not hash_equals`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/authbypass`
- **Rationale (cross-verification):** axis authbypass: secret compared with == not hash_equals (HIGH) from UNSLASHED-REQUEST in payment_scripts - nothing verified a secret first (a nonce is CSRF protection, not authentication)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-gateway-flutterwave.php:977` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-gateway-flutterwave.php
+++ b/includes/class-wc-gateway-flutterwave.php
@@ -977 +977 @@
+		// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 		$body = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          woo-rave
Version:         2.4.1
Finding:         broken_access_control via unauth-wc-api:tbz_wc_rave_gateway
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 1
Root Cause:      tbz_wc_rave_gateway -> verify_flutterwave_transaction()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
