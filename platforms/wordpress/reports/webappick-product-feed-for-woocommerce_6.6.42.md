# Vulnerability Scan Report — `webappick-product-feed-for-woocommerce` v6.6.42

- Generated: 2026-07-24 12:22:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cb49083e8453ea8d5c389c3dbca10b3dd15f2bb91950a8a552aa035045a00679`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 10 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟠 DESERIALIZE — `includes/helper.php:1107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches maybe_unserialize with no sanitizer/guard on the path. Dataflow: DESERIALIZE candidate via dataflow [multi-hop]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -1107 +1107 @@
+			// FIX: json_decode($feed_options) OR unserialize($feed_options, ['allowed_classes' => false])
 			$feed_options = maybe_unserialize( get_option( 'wf_feed_' . $filename ) );
```

### 🟢 LFI — `V5/Helper/FeedHelper.php:968` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $feed_service/$file_name/$info/$string/$type)]: taint reaches file

**Suggested fix (diff):**

```diff
--- a/V5/Helper/FeedHelper.php
+++ b/V5/Helper/FeedHelper.php
@@ -968 +968 @@
+// FIX: use an allowlist; validate_file($message) and restrict to a known base dir
 $message = $status ? \sprintf( 'Batch chunk file (%s) saved.', $file_name ) :
```

### 🟢 LFI — `V5/Helper/FeedHelper.php:999` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $feed_service/$file_name/$type)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/V5/Helper/FeedHelper.php
+++ b/V5/Helper/FeedHelper.php
@@ -999 +999 @@
+// FIX: use an allowlist; validate_file($data) and restrict to a known base dir
 $data = \file_get_contents( $file ); // Consider adding error handling here.
```

### 🟢 PATH_TRAVERSAL — `V5/Utility/FileSystem.php:66` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file/$path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/V5/Utility/FileSystem.php
+++ b/V5/Utility/FileSystem.php
@@ -66 +66 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 unlink( $file ); // phpcs:ignore
```

### 🟢 LFI — `V5/Utility/FileSystem.php:68` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file/$path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/V5/Utility/FileSystem.php
+++ b/V5/Utility/FileSystem.php
@@ -68 +68 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen( $file, 'w' ); // phpcs:ignore
```

### 🟢 XSS — `includes/action-handler.php:139` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/includes/action-handler.php
+++ b/includes/action-handler.php
@@ -139 +139 @@
+// FIX: esc_html( $config )   /* or esc_attr / wp_kses_post depending on context */
 Logs::write_log( $config->get_feed_file_name(), 'Feed Config::' . PHP_EOL . print_r( $config->get_config(), true ), 'info' );
```

### 🟢 PATH_TRAVERSAL — `includes/classes/class-woo-feed-savefile.php:138` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $file/$path)]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-savefile.php
+++ b/includes/classes/class-woo-feed-savefile.php
@@ -138 +138 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 unlink( $file ); // phpcs:ignore
```

### 🟢 LFI — `includes/classes/class-woo-feed-savefile.php:140` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $file/$path)]: taint reaches fopen

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-savefile.php
+++ b/includes/classes/class-woo-feed-savefile.php
@@ -140 +140 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen( $file, 'w' ); // phpcs:ignore
```

### 🟢 DESERIALIZE — `includes/helper.php:1545` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $configOnly/$data/$feed_option_name)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -1545 +1545 @@
+// FIX: json_decode($old_feed) OR unserialize($old_feed, ['allowed_classes' => false])
 $old_feed  = maybe_unserialize( get_option( 'wf_feed_' . $feed_option_name ) );
```

### 🟢 DESERIALIZE — `includes/helper.php:5699` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $feed_from)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -5699 +5699 @@
+// FIX: json_decode($base_feed) OR unserialize($base_feed, ['allowed_classes' => false])
 $base_feed = maybe_unserialize( get_option( 'wf_feed_' . $feed_from, array() ) );
```

### 🟢 PATH_TRAVERSAL — `includes/helper.php:5725` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `copy`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $feed_from)]: taint reaches copy

**Suggested fix (diff):**

```diff
--- a/includes/helper.php
+++ b/includes/helper.php
@@ -5725 +5725 @@
+// FIX: sanitize_file_name( basename( $original_file ) ) + base-dir containment check
 if ( copy( $original_file, $new_file ) ) {
```

## Cross-verified false positives

### ⚫ XSS — `admin/partials/woo-feed-category-mapping.php:69` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/woo-feed-category-mapping.php
+++ b/admin/partials/woo-feed-category-mapping.php
@@ -69 +69 @@
+					// FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
 					<button name="<?php echo isset( $_GET['action'] ) ? esc_attr( sanitize_text_field( wp_unslash($_GET['action']) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>" type="submit" class="button button-large button-primary woo-feed-btn-bg-gradient-blue"><?php esc_html_e( 'Save Mapping', 'woo-feed' ); ?></button>
```

### ⚫ XSS — `admin/partials/woo-feed-edit-tabs.php:107` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/partials/woo-feed-edit-tabs.php
+++ b/admin/partials/woo-feed-edit-tabs.php
@@ -107 +107 @@
+                                // FIX: esc_html( $_GET['action'] )   /* or esc_attr / wp_kses_post depending on context */
                                 <button name="<?php echo isset( $_GET['action'] ) ? esc_attr( sanitize_text_field( wp_unslash($_GET['action']) ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended ?>" type="submit" class="wfbtn updatefeed woo-feed-btn-bg-gradient-blue"><?php esc_html_e( 'Update and Generate Feed', 'woo-feed' ); ?></button>
```

### ⚫ XSS — `includes/classes/class-woo-feed-list-table.php:379` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-list-table.php
+++ b/includes/classes/class-woo-feed-list-table.php
@@ -379 +379 @@
+			// FIX: esc_html( $_REQUEST['orderby'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="orderby" value="' . esc_attr( $_REQUEST['orderby'] ) . '" />';
```

### ⚫ XSS — `includes/classes/class-woo-feed-list-table.php:382` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-list-table.php
+++ b/includes/classes/class-woo-feed-list-table.php
@@ -382 +382 @@
+			// FIX: esc_html( $_REQUEST['order'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="order" value="' . esc_attr( $_REQUEST['order'] ) . '" />';
```

### ⚫ XSS — `includes/classes/class-woo-feed-list-table.php:385` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-list-table.php
+++ b/includes/classes/class-woo-feed-list-table.php
@@ -385 +385 @@
+			// FIX: esc_html( $_REQUEST['post_mime_type'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="post_mime_type" value="' . esc_attr( $_REQUEST['post_mime_type'] ) . '" />';
```

### ⚫ XSS — `includes/classes/class-woo-feed-list-table.php:388` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/classes/class-woo-feed-list-table.php
+++ b/includes/classes/class-woo-feed-list-table.php
@@ -388 +388 @@
+			// FIX: esc_html( $_REQUEST['detached'] )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<input type="hidden" name="detached" value="' . esc_attr( $_REQUEST['detached'] ) . '" />';
```

---

```
======================================
Round Summary

Target:          webappick-product-feed-for-woocommerce
Version:         6.6.42
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive
Candidates:      11  FalsePositives(x-verified): 6
Root Cause:      $feed_options = maybe_unserialize( get_option( 'wf_feed_' . $filename ) );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
