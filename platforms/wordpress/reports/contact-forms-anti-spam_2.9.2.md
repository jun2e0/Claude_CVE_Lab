# Vulnerability Scan Report — `contact-forms-anti-spam` v2.9.2

- Generated: 2026-08-12 00:35:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `659ed50bbe9457d7c567e586197ff20fc23d2a0685041d707d4fa5db2b3d6585`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔶 axis_review | 5 |
| 🟣 authz_review | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/functions.php:281` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -281 +281 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### 🟡 SQLI — `includes/functions.php:3698` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -3698 +3698 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $wpdb )   /* never interpolate raw */
 : $wpdb->get_results( $sql, ARRAY_A );
```

### 🟢 LFI — `includes/functions.php:1850` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/functions.php
+++ b/includes/functions.php
@@ -1850 +1850 @@
+// FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
 $json_data = file_get_contents( $tmp_path );
```

### ⚪ XSS — `admin/partials/maspik-admin-display.php:2934` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/admin/partials/maspik-admin-display.php
+++ b/admin/partials/maspik-admin-display.php
@@ -2934 +2934 @@
+                                                    // FIX: esc_html( $woo_orders_zero )   /* or esc_attr / wp_kses_post depending on context */
                                                     echo maspik_toggle_button( 'maspik_woo_orders_check_zero_total', 'maspik_woo_orders_check_zero_total', 'maspik_woo_orders_check_zero_total', 'maspik-toggle togglebutton', 'yes-no', $woo_orders_zero ? 1 : 0 );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/functions.php:2216` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:maspik_dismiss_pointer`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax maspik_dismiss_pointer() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 SQL_INJECTION — `includes/functions.php:3698` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** axis sqli: $sort_dir reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `admin/class-maspik-admin.php:35` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=maspik_run_once, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/functions.php:621` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=spamcounter, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `includes/functions.php:2479` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from STORED(2nd-order) reaches a maybe_unserialize store (key=maspik_spam_key, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `includes/functions.php:2209` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler maspik_dismiss_pointer is [ANY-LOGGED-IN? | HIGH] with guard=maspik_dismiss_pointer_nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/views/statistics-page.php:86` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/statistics-page.php
+++ b/admin/views/statistics-page.php
@@ -86 +86 @@
+                    // FIX: esc_html( $_GET['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="date" id="start_date" name="start_date" value="<?php echo isset($_GET['start_date']) ? esc_attr($_GET['start_date']) : date('Y-m-d', strtotime('-30 days')); ?>">
```

### ⚫ XSS — `admin/views/statistics-page.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/views/statistics-page.php
+++ b/admin/views/statistics-page.php
@@ -90 +90 @@
+                    // FIX: esc_html( $_GET['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input type="date" id="end_date" name="end_date" value="<?php echo isset($_GET['end_date']) ? esc_attr($_GET['end_date']) : date('Y-m-d'); ?>">
```

### ⚫ SSRF — `includes/functions.php:1222` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: UNSLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from UNSLASHED-REQUEST in cfas_refresh_api, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          contact-forms-anti-spam
Version:         2.9.2
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      10  FalsePositives(x-verified): 3
Root Cause:      $response = wp_remote_post(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
