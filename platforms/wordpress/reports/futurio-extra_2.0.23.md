# Vulnerability Scan Report — `futurio-extra` v2.0.23

- Generated: 2026-07-23 04:13:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d07d91f87ce6775d88a11d161988375e81030800658e0e66fcc760de6a39e162`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `inc/demo/classes/importers/class-wp-import.php:375` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/demo/classes/importers/class-wp-import.php
+++ b/inc/demo/classes/importers/class-wp-import.php
@@ -375 +375 @@
+						// FIX: esc_html( $user_id )   /* or esc_attr / wp_kses_post depending on context */
 						echo ' ' . $user_id->get_error_message();
```

### 🟢 XSS — `inc/notify.php:103` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/notify.php
+++ b/inc/notify.php
@@ -103 +103 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url ?>">
```

### 🟢 XSS — `inc/notify.php:109` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/notify.php
+++ b/inc/notify.php
@@ -109 +109 @@
+// FIX: esc_html( $later_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $later_url ?>">
```

### 🟢 XSS — `inc/notify.php:121` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/notify.php
+++ b/inc/notify.php
@@ -121 +121 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url ?>">
```

### 🟢 XSS — `inc/notify.php:213` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/inc/notify.php
+++ b/inc/notify.php
@@ -213 +213 @@
+// FIX: esc_html( $dismiss_url )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?php echo $dismiss_url ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/demo/demos.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:futurio_ajax_import_xml`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_import_xml() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `inc/demo/demos.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:futurio_after_import`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_after_import() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          futurio-extra
Version:         2.0.23
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      echo ' ' . $user_id->get_error_message();
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
