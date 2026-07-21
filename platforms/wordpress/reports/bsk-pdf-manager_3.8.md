# Vulnerability Scan Report — `bsk-pdf-manager` v3.8

- Generated: 2026-07-20 16:45:54Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4c2e4677ef6bb9e71a3d167bfcc4a4be4c8ee2cf8f00860962dbc94a4e7bd4e5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `classes/dashboard/pdfs.php:672` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/classes/dashboard/pdfs.php
+++ b/classes/dashboard/pdfs.php
@@ -672 +672 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $all_pdfs )   /* never interpolate raw */
 $all_pdfs = $wpdb->get_results($sql.$whereCase.$orderCase);
```

### 🟢 XSS — `classes/shortcodes/pub/pub-upload-simple.php:61` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/classes/shortcodes/pub/pub-upload-simple.php
+++ b/classes/shortcodes/pub/pub-upload-simple.php
@@ -61 +61 @@
+// FIX: esc_html( $message_class )   /* or esc_attr / wp_kses_post depending on context */
 <p class="<?php echo ' ' . $message_class; ?>"><?php echo $message; ?></p>
```

### 🟣 BROKEN_ACCESS_CONTROL — `classes/dashboard/notification.php:22` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:bsk_pdfm_notification_set_status`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax bsk_pdfm_notification_set_status_fun() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          bsk-pdf-manager
Version:         3.8
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $all_pdfs = $wpdb->get_results($sql.$whereCase.$orderCase);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
