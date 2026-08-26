# Vulnerability Scan Report — `gianism` v6.0.1

- Generated: 2026-08-26 22:59:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `668eeaa5ae9315fcca636a14581810b3d37a4c256e7c53d3d2b727f561be2db7`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `app/Gianism/Service/AbstractService.php:406` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Gianism/Service/AbstractService.php
+++ b/app/Gianism/Service/AbstractService.php
@@ -406 +406 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo $this->login_button( $redirect_to, $is_register, $context );
```

### 🔶 PHP_OBJECT_INJECTION — `templates/fb-api.php:126` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=my_fb_status, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/setup/facebook.php:34` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/setup/facebook.php
+++ b/templates/setup/facebook.php
@@ -34 +34 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<?php printf( $this->_( '<strong>e.g.</strong> <code>%s</code>' ), esc_html( $_SERVER['HTTP_HOST'] ) ); ?>
```

### ⚫ XSS — `templates/setup/facebook.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `printf`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/setup/facebook.php
+++ b/templates/setup/facebook.php
@@ -52 +52 @@
+			// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 			<?php printf( $this->_( '<strong>e.g.</strong> <code>%s</code>' ), esc_html( $_SERVER['HTTP_HOST'] ) ); ?>
```

---

```
======================================
Round Summary

Target:          gianism
Version:         6.0.1
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo $this->login_button( $redirect_to, $is_register, $context );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
