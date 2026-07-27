# Vulnerability Scan Report — `multi-device-switcher` v1.8.7

- Generated: 2026-07-27 05:18:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48121fef543bb19bd1b97378ce58eaaa4b611ae50db64b0ef628873932d64c23`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 3 |

## Cross-verified false positives

### ⚫ HEADER_INJECTION — `multi-device-switcher.php:476` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/multi-device-switcher.php
+++ b/multi-device-switcher.php
@@ -476 +476 @@
+			// FIX: strip CR/LF and sanitize before header( $this )
 			setcookie( $this->cookie_name_pc_switcher, sanitize_text_field( wp_unslash( $_GET['pc-switcher'] ) ) ? '1' : '', 0, '/', '', is_ssl(), false );
```

### ⚫ XSS — `multi-device-switcher.php:549` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/multi-device-switcher.php
+++ b/multi-device-switcher.php
@@ -549 +549 @@
+// FIX: esc_html( $uri )   /* or esc_attr / wp_kses_post depending on context */
 <div class="pc-switcher"><a href="<?php echo esc_url( $uri ); ?>"><?php esc_html_e( 'Mobile', 'multi-device-switcher' ); ?></a><span class="active"><?php esc_html_e( 'PC', 'multi-device-switcher' ); ?></span></div>
```

### ⚫ XSS — `multi-device-switcher.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/multi-device-switcher.php
+++ b/multi-device-switcher.php
@@ -555 +555 @@
+// FIX: esc_html( $uri )   /* or esc_attr / wp_kses_post depending on context */
 <div class="pc-switcher"><span class="active"><?php esc_html_e( 'Mobile', 'multi-device-switcher' ); ?></span><a href="<?php echo esc_url( $uri ); ?>"><?php esc_html_e( 'PC', 'multi-device-switcher' ); ?></a></div>
```

---

```
======================================
Round Summary

Target:          multi-device-switcher
Version:         1.8.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 3
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
