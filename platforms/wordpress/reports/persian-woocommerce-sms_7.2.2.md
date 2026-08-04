# Vulnerability Scan Report — `persian-woocommerce-sms` v7.2.2

- Generated: 2026-08-04 00:55:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `9c9e40fe5a4dd00cd0e11835b252d120d74acd932e9847927dcaf1ea4acf9e05`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `src/Bulk.php:56` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/src/Bulk.php
+++ b/src/Bulk.php
@@ -56 +56 @@
+				       // FIX: esc_html( $mobiles )   /* or esc_attr / wp_kses_post depending on context */
 				       value="<?php echo $mobiles; ?>"
```

### ⚪ SQLI — `src/SMS/ListTable.php:449` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wpdb->query`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/src/SMS/ListTable.php
+++ b/src/SMS/ListTable.php
@@ -449 +449 @@
+			// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 			$wpdb->query( $sql );
```

### 🟣 BROKEN_ACCESS_CONTROL — `src/About.php:13` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pwoosms_hide_about_page`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Notice.php:14` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pwsms_update_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/Promotions.php:16` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:pwoosms_notice_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          persian-woocommerce-sms
Version:         7.2.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      value="<?php echo $mobiles; ?>"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
