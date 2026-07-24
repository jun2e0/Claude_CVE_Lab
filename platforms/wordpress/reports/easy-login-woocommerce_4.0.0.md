# Vulnerability Scan Report — `easy-login-woocommerce` v4.0.0

- Generated: 2026-07-24 08:30:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `12c7e89c850336d51a587c5236a31bf1653d3d1efb85ea6a05c0c6c7e5a6fb14`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 HEADER_INJECTION — `includes/class-xoo-el-form-handler.php:1106` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [interprocedural (param $value)]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/includes/class-xoo-el-form-handler.php
+++ b/includes/class-xoo-el-form-handler.php
@@ -1106 +1106 @@
+// FIX: strip CR/LF and sanitize before header( $rp_cookie )
 setcookie( $rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-xoo-elpof-core.php:55` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:xoo_elpof_update_profile`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_update_profile() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `xoo-form-fields-fw/admin/class-xoo-aff-fields.php:50` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:xoo_aff_reset_settings`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax reset_settings() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          easy-login-woocommerce
Version:         4.0.0
Finding:         header_injection via setcookie
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      setcookie( $rp_cookie, $value, 0, $rp_path, COOKIE_DOMAIN, is_ssl(), true );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
