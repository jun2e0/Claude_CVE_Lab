# Vulnerability Scan Report — `responsive-horizontal-vertical-and-accordion-tabs` v1.1.20

- Generated: 2026-07-29 03:55:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6efffce259a9748b98f9b86d5b5a4eb490a2b8c7f0f890865f792b5911added0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `wp-best-responsive-tabs.php:680` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-best-responsive-tabs.php
+++ b/wp-best-responsive-tabs.php
@@ -680 +680 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results ( $query);
```

### 🟡 SQLI — `wp-best-responsive-tabs.php:1787` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-best-responsive-tabs.php
+++ b/wp-best-responsive-tabs.php
@@ -1787 +1787 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $rows )   /* never interpolate raw */
 $rows = $wpdb->get_results ( $query,ARRAY_A);
```

## Cross-verified false positives

### ⚫ XSS — `wp-best-responsive-tabs.php:1245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-best-responsive-tabs.php
+++ b/wp-best-responsive-tabs.php
@@ -1245 +1245 @@
+                                           // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
                                            <input type="hidden" name="tabid" id="tabid" value="<?php echo intval($_GET['id']);?>">
```

### ⚫ XSS — `wp-best-responsive-tabs.php:2273` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wp-best-responsive-tabs.php
+++ b/wp-best-responsive-tabs.php
@@ -2273 +2273 @@
+										 // FIX: esc_html( $_GET['id'] )   /* or esc_attr / wp_kses_post depending on context */
 										 <input type="hidden" name="tabid" id="tabid" value="<?php echo intval(sanitize_text_field($_GET['id'])); ?>">
```

---

```
======================================
Round Summary

Target:          responsive-horizontal-vertical-and-accordion-tabs
Version:         1.1.20
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      $rows = $wpdb->get_results ( $query);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
