# Vulnerability Scan Report — `taxonomy-switcher` v1.1.1

- Generated: 2026-07-26 13:32:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8697a123bf35b62caf036364fc85524cd03b757c66a743932c6fe07eebd4f65c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 XSS — `Taxonomy_Switcher_UI.php:189` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 2 independent engines (custom, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path.

**Suggested fix (diff):**

```diff
--- a/Taxonomy_Switcher_UI.php
+++ b/Taxonomy_Switcher_UI.php
@@ -189 +189 @@
+			// FIX: esc_html( $slug )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<option value="' . esc_attr( $slug ) . '" ' . selected( $slug, $current, false ) . '>' . $tax_object->labels->name . '</option>';
```

## Cross-verified false positives

### ⚫ XSS — `Taxonomy_Switcher_UI.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Taxonomy_Switcher_UI.php
+++ b/Taxonomy_Switcher_UI.php
@@ -151 +151 @@
+							// FIX: esc_html( $_GET[ 'terms' ] )   /* or esc_attr / wp_kses_post depending on context */
 							<input placeholder="1,2,13" class="regular-text" type="text" id="taxonomy-switcher-terms" name="terms" value="<?php echo isset( $_GET[ 'terms' ] ) ? esc_attr( $_GET[ 'terms' ] ) : ''; ?>">
```

### ⚫ XSS — `Taxonomy_Switcher_UI.php:159` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/Taxonomy_Switcher_UI.php
+++ b/Taxonomy_Switcher_UI.php
@@ -159 +159 @@
+							// FIX: esc_html( $_GET['parent'] )   /* or esc_attr / wp_kses_post depending on context */
 							<input class="regular-text" type="text" id="taxonomy-switcher-parent" name="parent" value="<?php echo isset( $_GET['parent'] ) ? esc_attr( $_GET['parent'] ) : ''; ?>" placeholder="<?php esc_attr_e( 'Start typing to search for a term parent', 'taxonomy-switcher' ); ?>">
```

---

```
======================================
Round Summary

Target:          taxonomy-switcher
Version:         1.1.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      echo '<option value="' . esc_attr( $slug ) . '" ' . selected( $slug, $current, f
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
