# Vulnerability Scan Report — `wc-fields-factory` v4.1.9

- Generated: 2026-07-23 12:17:46Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ae506809e1e09d261f1d59ed8eeecace09e0c69f6cc0367fb743ff90698bd71f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 XSS — `includes/wcff_setup.php:362` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/wcff_setup.php
+++ b/includes/wcff_setup.php
@@ -362 +362 @@
+				    // FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 				    echo $this->load_value_filter($selected_context, $selected_record);
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `includes/wcff_dao.php:1211` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/includes/wcff_dao.php
+++ b/includes/wcff_dao.php
@@ -1211 +1211 @@
+		    // FIX: wp_safe_redirect( wp_validate_redirect( $_post_type, home_url() ) )
 		    wp_redirect( admin_url('edit.php?post_type='. rawurlencode( $_post_type)));
```

### ⚫ XSS — `views/meta_box_variation_fields.php:50` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/meta_box_variation_fields.php
+++ b/views/meta_box_variation_fields.php
@@ -50 +50 @@
+        						// FIX: esc_html( $_REQUEST['post_status'] )   /* or esc_attr / wp_kses_post depending on context */
         						<input type="hidden" name="post_status" class="post_status_page" value="<?php echo ! empty($_REQUEST['post_status']) ? esc_attr($_REQUEST['post_status']) : 'all'; ?>" />
```

### ⚫ XSS — `views/meta_box_variation_fields.php:54` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/views/meta_box_variation_fields.php
+++ b/views/meta_box_variation_fields.php
@@ -54 +54 @@
+        						// FIX: esc_html( $_REQUEST['author'] )   /* or esc_attr / wp_kses_post depending on context */
         						<input type="hidden" name="author" value="<?php echo esc_attr( $_REQUEST['author'] ); ?>" />
```

---

```
======================================
Round Summary

Target:          wc-fields-factory
Version:         4.1.9
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 3
Root Cause:      echo $this->load_value_filter($selected_context, $selected_record);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
