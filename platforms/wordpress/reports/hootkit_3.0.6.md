# Vulnerability Scan Report — `hootkit` v3.0.6

- Generated: 2026-07-24 04:48:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0d40c01d9179e471d3a3e004345c25105a9bc108810cb114cf83cc4e776b490e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 XSS — `admin/class-settings.php:276` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-settings.php
+++ b/admin/class-settings.php
@@ -276 +276 @@
+						// FIX: esc_html( $modtype )   /* or esc_attr / wp_kses_post depending on context */
 						<div id="hoot-tabblock-<?php echo $modtype; ?>" class="hoot-tabblock <?php if ( $modtype === $currentscreen ) echo 'hootactive'; ?>">
```

### 🟠 XSS — `admin/class-settings.php:394` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-settings.php
+++ b/admin/class-settings.php
@@ -394 +394 @@
+											// FIX: esc_html( $currentscreen )   /* or esc_attr / wp_kses_post depending on context */
 											if ( $currentscreen == $modtype ) echo ' hk-currentnav';
```

### 🟠 XSS — `admin/class-settings.php:431` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/class-settings.php
+++ b/admin/class-settings.php
@@ -431 +431 @@
+									// FIX: esc_html( $modtype )   /* or esc_attr / wp_kses_post depending on context */
 									if ( $modtype == $currentscreen ) echo ' hk-box-current';
```

### 🟠 XSS — `misc/code/code.php:216` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/misc/code/code.php
+++ b/misc/code/code.php
@@ -216 +216 @@
+					// FIX: esc_html( $blockid )   /* or esc_attr / wp_kses_post depending on context */
 					<div id="<?php echo $blockid; ?>" class="hoot-codeblock <?php if ( $tab === $activetab ) echo 'hootactive'; ?>">
```

### ⚪ XSS — `misc/import/include/class-admin.php:363` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/misc/import/include/class-admin.php
+++ b/misc/import/include/class-admin.php
@@ -363 +363 @@
+			// FIX: esc_html( $activedemo )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="hootkitimp_idx" class="hootkitimp_idx <?php if ( !$activedemo ) echo 'hootkit-active'; ?>">
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/class-notice.php:76` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:hootkit_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax hootkit_dismiss_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/class-settings.php:260` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-settings.php
+++ b/admin/class-settings.php
@@ -260 +260 @@
+							// FIX: esc_html( $modtype )   /* or esc_attr / wp_kses_post depending on context */
 							<div class="hootkit-tab <?php if ( $modtype === $currentscreen ) echo 'hootactive'; ?>" data-tabid="<?php echo esc_attr( $modtype ); ?>"><?php echo esc_html( hootkit()->get_string( 'setting-' . $modtype ) ); ?></div>
```

### ⚫ XSS — `misc/code/code.php:195` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/misc/code/code.php
+++ b/misc/code/code.php
@@ -195 +195 @@
+					// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 					<div class="hoot-codetab <?php if ( $tab === $activetab ) echo 'hootactive'; ?>" data-codeid="<?php echo esc_attr( $tab ); ?>"><?php echo esc_html( $label ); ?></div>
```

### ⚫ XSS — `misc/import/include/class-admin.php:275` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/misc/import/include/class-admin.php
+++ b/misc/import/include/class-admin.php
@@ -275 +275 @@
+						 // FIX: esc_html( $demoslug )   /* or esc_attr / wp_kses_post depending on context */
 						 ?><div id="<?php echo sanitize_html_class( 'hootkitimp-' . $demoslug ); ?>" class="hootkitimp-single <?php if ( $activedemo === $demoslug ) echo 'hootkit-active'; ?>"><?php
```

### ⚫ XSS — `widgets/products-search/view.php:25` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/products-search/view.php
+++ b/widgets/products-search/view.php
@@ -25 +25 @@
+				// FIX: esc_html( $searchcat )   /* or esc_attr / wp_kses_post depending on context */
 				echo '<option value="" ' . ( ( empty( $searchcat ) ) ? 'selected="selected"' : '' ) . '>' . esc_attr( $catlabel ) . '</option>';
```

### ⚫ XSS — `widgets/products-search/view.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/widgets/products-search/view.php
+++ b/widgets/products-search/view.php
@@ -28 +28 @@
+					// FIX: esc_html( $term )   /* or esc_attr / wp_kses_post depending on context */
 					echo '<option value="' . esc_attr( $term->slug ) . '" ' . ( ( $searchcat == $term->slug ) ? 'selected="selected"' : '' ) . '>' . esc_attr( $term->name ) . '</option>';
```

---

```
======================================
Round Summary

Target:          hootkit
Version:         3.0.6
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 5
Root Cause:      <div id="hoot-tabblock-<?php echo $modtype; ?>" class="hoot-tabblock <?php if ( 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
