# Vulnerability Scan Report — `filter-page-by-template` v3.1

- Generated: 2026-08-18 07:11:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bc3c31086e46f32bca90b74e2ee1dc0160d4824c92ee966a948744f99e3ea86c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟣 authz_review | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `filter-page-by-template.php:43` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/filter-page-by-template.php
+++ b/filter-page-by-template.php
@@ -43 +43 @@
+			// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="all_missing" style="color:red" <?php echo ( $template == 'all_missing' )? ' selected="selected" ' : "";?>><?php _e( 'All Missing Page Templates', 'filter-page-by-template' ) ?></option>
```

### ⚪ XSS — `filter-page-by-template.php:117` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/filter-page-by-template.php
+++ b/filter-page-by-template.php
@@ -117 +117 @@
+	        			// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 	        			echo '<span title="Template file: '.$template.'">'.$templates[ $template ].'</span>';
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/five_star_wp_rate_notice.php:6` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fpbt_five_star_wp_rate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_handle() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `filter-page-by-template.php:44` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filter-page-by-template.php
+++ b/filter-page-by-template.php
@@ -44 +44 @@
+			// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 			<option value="default" <?php echo ( $template == 'default' )? ' selected="selected" ' : "";?>><?php echo esc_html( $default_title ); ?></option>
```

### ⚫ XSS — `filter-page-by-template.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/filter-page-by-template.php
+++ b/filter-page-by-template.php
@@ -120 +120 @@
+	        			// FIX: esc_html( $template )   /* or esc_attr / wp_kses_post depending on context */
 	        			echo '<span style="color:red" title="' . esc_attr( __( 'This template file does not exist', 'filter-page-by-template' ) ) . '">'.$template.'</span>';
```

---

```
======================================
Round Summary

Target:          filter-page-by-template
Version:         3.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      <option value="all_missing" style="color:red" <?php echo ( $template == 'all_mis
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
