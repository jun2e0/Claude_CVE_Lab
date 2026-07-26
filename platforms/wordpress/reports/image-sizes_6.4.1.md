# Vulnerability Scan Report — `image-sizes` v6.4.1

- Generated: 2026-07-26 03:23:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `95aeb1045fc5a02a9341865244f8cf7d210c9b22e05ea93fc77e9e041db6dbda`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `app/API/Convert_Webp.php:325` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/API/Convert_Webp.php
+++ b/app/API/Convert_Webp.php
@@ -325 +325 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $total_attachments )   /* never interpolate raw */
 $total_attachments       = $wpdb->get_var( $total_attachments_query );
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Bootstrap/AdminNotice.php:35` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:thumbpress_dismiss_pro_not_activated`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax dismiss_pro_not_activated_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `app/API/Regenerate.php:27` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_results`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/app/API/Regenerate.php
+++ b/app/API/Regenerate.php
@@ -27 +27 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $images )   /* never interpolate raw */
 		$images               = $wpdb->get_results( $wpdb->prepare( "SELECT `ID` FROM `$wpdb->posts` WHERE `post_type` = 'attachment' AND `post_mime_type` LIKE 'image/%' AND `post_status` != 'trash' LIMIT %d OFFSET %d", $limit, $offset ) );
```

---

```
======================================
Round Summary

Target:          image-sizes
Version:         6.4.1
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $total_attachments       = $wpdb->get_var( $total_attachments_query );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
