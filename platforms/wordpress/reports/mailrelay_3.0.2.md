# Vulnerability Scan Report — `mailrelay` v3.0.2

- Generated: 2026-07-28 01:49:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f4b6e042d21664e84815efdfbbf73086d088aef39d15a102e6bc966d9c5dac99`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 11 |

## Cross-verified false positives

### ⚫ XSS — `inc/class-mailrelay-pages.php:110` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelay-pages.php
+++ b/inc/class-mailrelay-pages.php
@@ -110 +110 @@
+				// FIX: esc_html( $authenticated )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=mailrelay&tab=Authentication" class="nav-tab <?php echo ( $authenticated && 'Authentication' !== $tab ) ? 'hidden' : ''; ?> <?php echo ( 'Authentication' === $tab ? 'nav-tab-active' : '' ); ?>"><?php esc_html_e( 'Authentication', 'mailrelay' ); ?></a>
```

### ⚫ XSS — `inc/class-mailrelay-pages.php:111` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelay-pages.php
+++ b/inc/class-mailrelay-pages.php
@@ -111 +111 @@
+				// FIX: esc_html( $disconnected )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=mailrelay&tab=Settings" class="nav-tab <?php echo ( $disconnected ? 'hidden' : '' ); ?> <?php echo ( 'Settings' === $tab ? 'nav-tab-active' : '' ); ?>"><?php esc_html_e( 'Settings', 'mailrelay' ); ?></a>
```

### ⚫ XSS — `inc/class-mailrelay-pages.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelay-pages.php
+++ b/inc/class-mailrelay-pages.php
@@ -112 +112 @@
+				// FIX: esc_html( $disconnected )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=mailrelay&tab=Manual" class="nav-tab <?php echo ( $disconnected ? 'hidden' : '' ); ?> <?php echo ( 'Manual' === $tab ? 'nav-tab-active' : '' ); ?>"><?php esc_html_e( 'Manual Sync', 'mailrelay' ); ?></a>
```

### ⚫ XSS — `inc/class-mailrelay-pages.php:114` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelay-pages.php
+++ b/inc/class-mailrelay-pages.php
@@ -114 +114 @@
+					// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 					<a href="?page=mailrelay&tab=WooCommerce" class="nav-tab <?php echo ( 'WooCommerce' === $tab ? 'nav-tab-active' : '' ); ?>"><?php esc_html_e( 'WooCommerce Sync', 'mailrelay' ); ?></a>
```

### ⚫ XSS — `inc/class-mailrelay-pages.php:330` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelay-pages.php
+++ b/inc/class-mailrelay-pages.php
@@ -330 +330 @@
+				// FIX: esc_html( $value['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr( $value['id'] ); ?>" <?php echo in_array( $value['id'], $mailrelay_auto_sync_groups ) ? 'selected' : ''; // phpcs:ignore WordPress.PHP.StrictInArray.MissingTrueStrict ?>><?php echo esc_html( $value['name'] ); ?></option>
```

### ⚫ XSS — `inc/class-mailrelay-pages.php:355` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelay-pages.php
+++ b/inc/class-mailrelay-pages.php
@@ -355 +355 @@
+				// FIX: esc_html( $value['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr( $value['id'] ); ?>" <?php selected( in_array( $value['id'], $selected_groups ) );  // phpcs:ignore WordPress.PHP.StrictInArray.MissingTrueStrict ?>><?php echo esc_html( $value['name'] ); ?></option>
```

### ⚫ XSS — `inc/class-mailrelaypages.php:101` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelaypages.php
+++ b/inc/class-mailrelaypages.php
@@ -101 +101 @@
+				// FIX: esc_html( $authenticated )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=mailrelay&tab=Authentication" class="nav-tab <?php echo ( $authenticated ? 'hidden' : '' ); ?> <?php echo ( 'Authentication' === $tab ? 'nav-tab-active' : '' ); ?>"><?php esc_html_e( 'Authentication', 'mailrelay' ); ?></a>
```

### ⚫ XSS — `inc/class-mailrelaypages.php:102` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelaypages.php
+++ b/inc/class-mailrelaypages.php
@@ -102 +102 @@
+				// FIX: esc_html( $disconnected )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=mailrelay&tab=Settings" class="nav-tab <?php echo ( $disconnected ? 'hidden' : '' ); ?> <?php echo ( 'Settings' === $tab ? 'nav-tab-active' : '' ); ?>"><?php esc_html_e( 'Settings', 'mailrelay' ); ?></a>
```

### ⚫ XSS — `inc/class-mailrelaypages.php:103` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelaypages.php
+++ b/inc/class-mailrelaypages.php
@@ -103 +103 @@
+				// FIX: esc_html( $disconnected )   /* or esc_attr / wp_kses_post depending on context */
 				<a href="?page=mailrelay&tab=Manual" class="nav-tab <?php echo ( $disconnected ? 'hidden' : '' ); ?> <?php echo ( 'Manual' === $tab ? 'nav-tab-active' : '' ); ?>"><?php esc_html_e( 'Manual Sync', 'mailrelay' ); ?></a>
```

### ⚫ XSS — `inc/class-mailrelaypages.php:366` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelaypages.php
+++ b/inc/class-mailrelaypages.php
@@ -366 +366 @@
+				// FIX: esc_html( $value['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr( $value['id'] ); ?>" <?php echo in_array( $value['id'], $mailrelay_auto_sync_groups ) ? 'selected' : ''; // phpcs:ignore WordPress.PHP.StrictInArray.MissingTrueStrict ?>><?php echo esc_html( $value['name'] ); ?></option>
```

### ⚫ XSS — `inc/class-mailrelaypages.php:391` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/inc/class-mailrelaypages.php
+++ b/inc/class-mailrelaypages.php
@@ -391 +391 @@
+				// FIX: esc_html( $value['id'] )   /* or esc_attr / wp_kses_post depending on context */
 				<option value="<?php echo esc_attr( $value['id'] ); ?>" <?php selected( in_array( $value['id'], $selected_groups ) );  // phpcs:ignore WordPress.PHP.StrictInArray.MissingTrueStrict ?>><?php echo esc_html( $value['name'] ); ?></option>
```

---

```
======================================
Round Summary

Target:          mailrelay
Version:         3.0.2
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 11
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
