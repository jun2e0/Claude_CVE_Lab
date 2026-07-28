# Vulnerability Scan Report — `domain-mapping-system` v2.2.7

- Generated: 2026-07-28 05:39:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a678452e1ab4d9a83db67eed84015439542f9ad7d16cb280da31d517ed340ba`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/api/v1/controllers/class-dms-mapping-values-controller.php:178` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/api/v1/controllers/class-dms-mapping-values-controller.php
+++ b/includes/api/v1/controllers/class-dms-mapping-values-controller.php
@@ -178 +178 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			$include        = $request->get_param( 'include' );
```

### 🟠 LFI — `includes/api/v1/controllers/class-dms-mapping-values-controller.php:179` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/api/v1/controllers/class-dms-mapping-values-controller.php
+++ b/includes/api/v1/controllers/class-dms-mapping-values-controller.php
@@ -179 +179 @@
+			// FIX: use an allowlist; validate_file($mapping_values) and restrict to a known base dir
 			$mapping_values = $this->prepare_item( $mapping_values, $include );
```

### 🟠 LFI — `includes/api/v1/controllers/class-dms-mappings-controller.php:183` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/api/v1/controllers/class-dms-mappings-controller.php
+++ b/includes/api/v1/controllers/class-dms-mappings-controller.php
@@ -183 +183 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			$include = $request->get_param('include');
```

### 🟠 LFI — `includes/api/v1/controllers/class-dms-mappings-controller.php:185` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/api/v1/controllers/class-dms-mappings-controller.php
+++ b/includes/api/v1/controllers/class-dms-mappings-controller.php
@@ -185 +185 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			if ( ! empty( $include ) && in_array( 'mapping_values', $include ) ) {
```

### 🟠 LFI — `includes/api/v1/controllers/class-dms-mappings-controller.php:190` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/api/v1/controllers/class-dms-mappings-controller.php
+++ b/includes/api/v1/controllers/class-dms-mappings-controller.php
@@ -190 +190 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			if ( ! empty( $include ) && in_array( 'mapping_metas', $include ) ) {
```

### 🟡 XSS — `templates/pagination.php:8` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/pagination.php
+++ b/templates/pagination.php
@@ -8 +8 @@
+// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 <a href="<?= site_url() ?>/wp-admin/admin.php?page=domain-mapping-system&paged=<?= $page - 1 ?>"
```

### 🟡 XSS — `templates/pagination.php:16` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/templates/pagination.php
+++ b/templates/pagination.php
@@ -16 +16 @@
+// FIX: esc_html( $page )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo $page ?> <?php echo __('of', 'domain-mapping-system'); ?> <span class="total-pages"></span>
```

### ⚪ LFI — `includes/api/v1/controllers/class-dms-mapping-values-controller.php:198` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/api/v1/controllers/class-dms-mapping-values-controller.php
+++ b/includes/api/v1/controllers/class-dms-mapping-values-controller.php
@@ -198 +198 @@
+	// FIX: use an allowlist; validate_file($mapping_values) and restrict to a known base dir
 	public static function prepare_item( $mapping_values, $include ): array {
```

### ⚪ LFI — `includes/api/v1/controllers/class-dms-mapping-values-controller.php:208` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/api/v1/controllers/class-dms-mapping-values-controller.php
+++ b/includes/api/v1/controllers/class-dms-mapping-values-controller.php
@@ -208 +208 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			if ( ! empty( $include ) && in_array( 'object', $include ) ) {
```

### ⚪ LFI — `includes/api/v1/controllers/class-dms-mapping-values-controller.php:212` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/api/v1/controllers/class-dms-mapping-values-controller.php
+++ b/includes/api/v1/controllers/class-dms-mapping-values-controller.php
@@ -212 +212 @@
+			// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 			if ( ! empty( $include ) && in_array( 'mapped_link', $include ) ) {
```

## Cross-verified false positives

### ⚫ SQLI — `sunrise.php:37` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_row`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/sunrise.php
+++ b/sunrise.php
@@ -37 +37 @@
+	// FIX: $wpdb->prepare( "... WHERE col = %s", $native_site )   /* never interpolate raw */
 	$native_site = $wpdb->get_row( $wpdb->prepare( "SELECT blog_id FROM {$wpdb->blogs} WHERE domain = %s AND path = %s", $domain, '/' ) );
```

---

```
======================================
Round Summary

Target:          domain-mapping-system
Version:         2.2.7
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      $include        = $request->get_param( 'include' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
