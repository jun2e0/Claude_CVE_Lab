# Vulnerability Scan Report — `wporlogin` v3.0.3

- Generated: 2026-07-28 23:30:00Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `89ef5ccb9d9ff3063c25c667622c26333bbd6685d9db2360d0dc11dd8894e063`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `admin/partials/wporlogin-admin-limit-login.php:95` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/partials/wporlogin-admin-limit-login.php
+++ b/admin/partials/wporlogin-admin-limit-login.php
@@ -95 +95 @@
+// FIX: esc_html( $current_ip )   /* or esc_attr / wp_kses_post depending on context */
 <?php printf( __('Add my current IP (%s)', 'wporlogin'), $current_ip ); ?>
```

## Cross-verified false positives

### ⚫ SSRF — `public/class-wporlogin-public-security.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/public/class-wporlogin-public-security.php
+++ b/public/class-wporlogin-public-security.php
@@ -180 +180 @@
+// FIX: wp_http_validate_url( $respuesta ) + host allowlist before the request
 $respuesta = wp_remote_post( 'https://www.google.com/recaptcha/api/siteverify', [
```

### ⚫ SQLI — `public/class-wporlogin-public-limit-login.php:139` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-wporlogin-public-limit-login.php
+++ b/public/class-wporlogin-public-limit-login.php
@@ -139 +139 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
         $record = $wpdb->get_row( $wpdb->prepare( "SELECT * FROM {$this->table_name} WHERE ip = %s", $ip ) );
```

### ⚫ SQLI — `public/class-wporlogin-public-limit-login.php:232` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-wporlogin-public-limit-login.php
+++ b/public/class-wporlogin-public-limit-login.php
@@ -232 +232 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $record )   /* never interpolate raw */
         $record = $wpdb->get_row( $wpdb->prepare( "SELECT attempts, locked_until FROM {$this->table_name} WHERE ip = %s", $ip ) );
```

---

```
======================================
Round Summary

Target:          wporlogin
Version:         3.0.3
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      <?php printf( __('Add my current IP (%s)', 'wporlogin'), $current_ip ); ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
