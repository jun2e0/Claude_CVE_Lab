# Vulnerability Scan Report — `hide-price-until-login` v1.1.2

- Generated: 2026-12-12 11:37:23Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4adadf50f35d40cf75652e4191ff8c1fe3b6eef7b96fbe2033e964c466766a26`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 2 |
| 🧭 sweep_review | 2 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/main.php:670` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/main.php
+++ b/includes/main.php
@@ -670 +670 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response          = wp_remote_post(
```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/main.php:641` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ced_hpul_submit_register_data is [PUBLIC | CRITICAL+SENSITIVE] with guard=ced_hpul_ajax_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/main.php:871` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `read-only`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:READ-ONLY+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler ced_hp_submit_price_passw is [PUBLIC | READ-ONLY+SENSITIVE] with guard=ced_hp_price_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_ced_hp_submit_guest_registration_form -> ced_hpul_submit_register_data`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_ced_hp_submit_guest_registration_form reaches ced_hpul_submit_register_data() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

### 🧭 BROKEN_ACCESS_CONTROL — `?:0` (medium confidence)

- **Verdict:** sweep_review
- **Sink:** `wp_ajax_nopriv_ced_hp_submit_price_passw -> ced_hp_submit_price_passw`  |  **Severity hint:** high  |  **Engines:** sweep  |  **Guards:** guard:NONE
- **Semgrep rule:** `sweep/sensitive`
- **Rationale (cross-verification):** engine8 sweep: entry point wp_ajax_nopriv_ced_hp_submit_price_passw reaches ced_hp_submit_price_passw() with NO authorization guard, and that path touches credential option. §H-7: an unguarded entry point reaching a credential/hash/backup is the shape Patchstack accepts as BAC - but 'with demonstrated impact' is a MANUAL call, so read it and prove the value actually reaches the response before reporting.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          hide-price-until-login
Version:         1.1.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      $response          = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
