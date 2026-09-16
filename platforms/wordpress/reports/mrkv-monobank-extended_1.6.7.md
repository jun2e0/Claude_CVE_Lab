# Vulnerability Scan Report — `mrkv-monobank-extended` v1.6.7

- Generated: 2026-09-16 05:53:57Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `623bbf06980388ea743d8661f2d492a1c04c6c2daea21d65433433022cb794cd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-wc-morkva-mono-gateway.php:52` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-wc-api:morkva-monopay`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-wc-api handler mrkv_mono_callback_success() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ LFI — `includes/class-wc-morkva-mono-gateway.php:485` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/class-wc-morkva-mono-gateway.php
+++ b/includes/class-wc-morkva-mono-gateway.php
@@ -485 +485 @@
+        // FIX: use an allowlist; validate_file($mrkv_mono_callback_json) and restrict to a known base dir
         $mrkv_mono_callback_json = @file_get_contents('php://input');
```

### ⚫ SSRF — `includes/class-morkva-mono-orders.php:436` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-morkva-mono-orders.php
+++ b/includes/class-morkva-mono-orders.php
@@ -436 +436 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_get('https://api.monobank.ua/api/merchant/invoice/status?invoiceId=' . $invoice_number, $mrkv_mono_args);
```

---

```
======================================
Round Summary

Target:          mrkv-monobank-extended
Version:         1.6.7
Finding:         broken_access_control via unauth-wc-api:morkva-monopay
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      morkva-monopay -> mrkv_mono_callback_success()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
