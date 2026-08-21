# Vulnerability Scan Report — `solr-power` v2.6.0

- Generated: 2026-08-21 04:20:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d4302dceb63ee6ba30cf1d03202a1616765822125297903c85a198f7ec80b0ae`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🔵 OPTIONS_WRITE — `includes/class-solrpower-options.php:106` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_site_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/class-solrpower-options.php
+++ b/includes/class-solrpower-options.php
@@ -106 +106 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_site_option( $option, $value );
```

### ⚪ XSS — `solr-options-page.php:33` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/solr-options-page.php
+++ b/solr-options-page.php
@@ -33 +33 @@
+			// FIX: esc_html( $_GET['settings-updated'] )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo ( ! isset( $_GET['settings-updated'] ) ) ? 'nav-tab-active' : ''; ?>" id="solr_info-tab" href="#top#solr_info"><span class="dashicons dashicons-info"></span>
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-solrpower.php:53` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:solr_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler ajax_search() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/class-solrpower-options.php:420` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-solrpower-options.php
+++ b/includes/class-solrpower-options.php
@@ -420 +420 @@
+				// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="text" name="plugin_s4wp_settings[' . esc_attr( $field_name ) . ']" value="' . esc_attr( $value ) . '"/>';
```

### ⚫ XSS — `includes/class-solrpower-options.php:424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-solrpower-options.php
+++ b/includes/class-solrpower-options.php
@@ -424 +424 @@
+				// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<input type="checkbox" name="plugin_s4wp_settings[' . esc_attr( $field_name ) . ']" value="1" ' . checked( $value, 1, false ) . '/>';
```

### ⚫ XSS — `includes/class-solrpower-options.php:436` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-solrpower-options.php
+++ b/includes/class-solrpower-options.php
@@ -436 +436 @@
+					// FIX: esc_html( $field_name )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<input type="radio" name="plugin_s4wp_settings[' . esc_attr( $field_name ) . ']" value="' . esc_attr( $choice ) . '" ' . checked( $value, $choice, false ) . '/>';
```

### ⚫ XSS — `includes/class-solrpower-options.php:451` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-solrpower-options.php
+++ b/includes/class-solrpower-options.php
@@ -451 +451 @@
+					// FIX: esc_html( $choice )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="' . esc_attr( $choice ) . '" ' . selected( $value, $choice, false ) . '>' . esc_attr( $choice ) . '</option>';
```

---

```
======================================
Round Summary

Target:          solr-power
Version:         2.6.0
Finding:         options_write via update_site_option
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 4
Root Cause:      update_site_option( $option, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
