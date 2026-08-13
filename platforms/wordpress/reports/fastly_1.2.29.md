# Vulnerability Scan Report — `fastly` v1.2.29

- Generated: 2026-08-13 06:22:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `33dcb9338216ac2e2ede8b18ea20192dd36aaa827b43dcf3112e60be880c6b41`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `src/settings-page.php:56` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fastly_vcl_update_ok`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** logged_in, nonce
- **Rationale (cross-verification):** Authenticated ajax fastly_vcl_update_ok_callback() writes state with no capability/ownership check (guards=['logged_in', 'nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 RCE — `src/classes/edgemodules.php:124` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `callable injection`  |  **Severity hint:** critical  |  **Engines:** axes  |  **Guards:** sev:HIGH
- **Axis:** `axes/rce`
- **Rationale (cross-verification):** axis rce: callable injection (HIGH) reached from STORED(2nd-order) in getModulesWithData - no allowlist and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `src/settings-page.php:1022` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:sanitized] the sink value is fully wrapped by a class-appropriate sanitizer on the line. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/src/settings-page.php
+++ b/src/settings-page.php
@@ -1022 +1022 @@
+// FIX: esc_html( $result )   /* or esc_attr / wp_kses_post depending on context */
 echo wp_json_encode($result);
```

### ⚫ OPEN_REDIRECT — `src/settings-page.php:2164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 engines agree input reaches wp_redirect, but the code path is guarded (auth, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/src/settings-page.php
+++ b/src/settings-page.php
@@ -2164 +2164 @@
+            // FIX: wp_safe_redirect( wp_validate_redirect( $_SERVER["HTTP_REFERER"], home_url() ) )
             wp_redirect( $_SERVER["HTTP_REFERER"], 302, 'WordPress' );
```

### ⚫ XSS — `src/settings-page.php:1690` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/src/settings-page.php
+++ b/src/settings-page.php
@@ -1690 +1690 @@
+                                          // FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
                                           cols="<?php echo esc_attr( self::INPUT_TEXTAREA_COLS  )?>"><?php echo esc_html( $html ) ?></textarea>
```

---

```
======================================
Round Summary

Target:          fastly
Version:         1.2.29
Finding:         broken_access_control via authed-ajax:fastly_vcl_update_ok
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 3
Root Cause:      wp_ajax_fastly_vcl_update_ok -> fastly_vcl_update_ok_callback()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
