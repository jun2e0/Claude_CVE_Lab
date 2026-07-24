# Vulnerability Scan Report — `smartcrawl-seo` v3.16.2

- Generated: 2026-07-24 06:44:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `52ed014f33396ad4e1cde06beefa1b1be1640e75fa5cb35eda8d8fb5dadeaafb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 3 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/core/configs/class-controller.php:186` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/core/configs/class-controller.php
+++ b/includes/core/configs/class-controller.php
@@ -186 +186 @@
+		// FIX: use an allowlist; validate_file($config_json) and restrict to a known base dir
 		$config_json = file_get_contents( $_FILES['file']['tmp_name'] ); // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟠 LFI — `includes/core/controllers/class-ajax-search.php:102` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/core/controllers/class-ajax-search.php
+++ b/includes/core/controllers/class-ajax-search.php
@@ -102 +102 @@
+			// FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
 			$args['include'] = is_array( $term_id ) ? $term_id : array( $term_id );
```

### ⚪ XSS — `includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php:31` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php
+++ b/includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php
@@ -31 +31 @@
+		// FIX: esc_html( $device )   /* or esc_attr / wp_kses_post depending on context */
 		class="<?php echo 'desktop' === $device ? 'active' : 'sui-tooltip'; ?>"
```

### ⚪ XSS — `includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php:39` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php
+++ b/includes/core/admin/templates/lighthouse/lighthouse-extra-actions.php
@@ -39 +39 @@
+		// FIX: esc_html( $device )   /* or esc_attr / wp_kses_post depending on context */
 		class="<?php echo 'mobile' === $device ? 'active' : 'sui-tooltip'; ?>"
```

### ⚪ LFI — `includes/modules/advanced/redirects/class-controller.php:1281` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/advanced/redirects/class-controller.php
+++ b/includes/modules/advanced/redirects/class-controller.php
@@ -1281 +1281 @@
+		// FIX: use an allowlist; validate_file($file) and restrict to a known base dir
 		$file = fopen( $file_name, 'r' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_read_fopen
```

### ⚪ LFI — `includes/modules/advanced/redirects/class-controller.php:1319` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/modules/advanced/redirects/class-controller.php
+++ b/includes/modules/advanced/redirects/class-controller.php
@@ -1319 +1319 @@
+		// FIX: use an allowlist; validate_file($redirects_data) and restrict to a known base dir
 		$redirects_data = file_get_contents( $file_name ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/modules/advanced/seomoz/class-controller.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:smartcrawl_update_moz_conn`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_moz_connection() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/class-admin.php:73` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wds_dismiss_message`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax smartcrawl_dismiss_message() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/core/admin/settings/class-onpage.php:383` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wds-onpage-save-static-home`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax json_save_static_homepage_meta() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `includes/core/admin/settings/class-schema.php:308` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/core/admin/settings/class-schema.php
+++ b/includes/core/admin/settings/class-schema.php
@@ -308 +308 @@
+		// FIX: $wpdb->prepare( "... WHERE col = %s", $meta_keys )   /* never interpolate raw */
 		$meta_keys = $wpdb->get_col( $wpdb->prepare( "SELECT DISTINCT meta_key from $wpdb->postmeta WHERE meta_key LIKE %s", '%' . $wpdb->esc_like( $search_query ) . '%' ) );
```

---

```
======================================
Round Summary

Target:          smartcrawl-seo
Version:         3.16.2
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 1
Root Cause:      $config_json = file_get_contents( $_FILES['file']['tmp_name'] ); // phpcs:ignore
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
