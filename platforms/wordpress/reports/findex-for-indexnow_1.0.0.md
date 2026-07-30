# Vulnerability Scan Report — `findex-for-indexnow` v1.0.0

- Generated: 2026-07-29 23:58:58Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `993c5f1df4a0aa92d033f21fa18ab8280eb916c270f7627a37d4b5279be85877`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/class-finedex-admin.php:478` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-finedex-admin.php
+++ b/includes/class-finedex-admin.php
@@ -478 +478 @@
+        // FIX: esc_html( $settings['auto_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="checkbox" name="finedex_settings[auto_enabled]" value="1" ' . checked( ! empty( $settings['auto_enabled'] ), true, false ) . '>';
```

### 🔵 XSS — `includes/class-finedex-admin.php:511` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-finedex-admin.php
+++ b/includes/class-finedex-admin.php
@@ -511 +511 @@
+        // FIX: esc_html( $settings['log_enabled'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="checkbox" name="finedex_settings[log_enabled]" value="1" ' . checked( ! empty( $settings['log_enabled'] ), true, false ) . '>';
```

## Cross-verified false positives

### ⚫ XSS — `includes/class-finedex-admin.php:517` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-finedex-admin.php
+++ b/includes/class-finedex-admin.php
@@ -517 +517 @@
+        // FIX: esc_html( $settings['log_limit'] )   /* or esc_attr / wp_kses_post depending on context */
         echo '<input type="number" name="finedex_settings[log_limit]" value="' . esc_attr( absint( $settings['log_limit'] ) ) . '" min="20" max="1000" step="1">';
```

---

```
======================================
Round Summary

Target:          findex-for-indexnow
Version:         1.0.0
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo '<input type="checkbox" name="finedex_settings[auto_enabled]" value="1" ' .
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
