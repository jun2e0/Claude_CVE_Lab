# Vulnerability Scan Report — `wplegalpages` v3.6.9

- Generated: 2026-07-24 03:20:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `97aa918f9227ba10d3269799b526abee3a8a0ed0894cb0e785e3bba28122e50e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 11 |

## Findings (candidates / confirmed)

### 🔵 XSS — `admin/admin-settings-ver818.php:184` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -184 +184 @@
+				// FIX: esc_html( $lp_general['generate'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><label class="switch"><input type="checkbox" <?php echo ( isset( $lp_general['generate'] ) && '1' === $lp_general['generate'] ) ? 'checked="checked"' : ''; ?> name="lp-generate" value="1" >
```

## Cross-verified false positives

### ⚫ XSS — `admin/admin-settings-ver818.php:152` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -152 +152 @@
+				// FIX: esc_html( $lp_general['domain'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><b><?php esc_attr_e( 'Domain Name:', 'wplegalpages' ); ?></b></td><td><input type="text" name="lp-domain-name" value="<?php echo ! empty( $lp_general['domain'] ) ? esc_attr( $lp_general['domain'] ) : esc_url_raw( get_bloginfo( 'url' ) ); ?>" /></td><td>[Domain]</td>
```

### ⚫ XSS — `admin/admin-settings-ver818.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -155 +155 @@
+				// FIX: esc_html( $lp_general['business'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><b><?php esc_attr_e( 'Business Name:', 'wplegalpages' ); ?></b></td><td><input type="text" name="lp-business-name" value="<?php echo ! empty( $lp_general['business'] ) ? esc_attr( $lp_general['business'] ) : ''; ?>" /></td><td>[Business Name]</td>
```

### ⚫ XSS — `admin/admin-settings-ver818.php:158` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -158 +158 @@
+				// FIX: esc_html( $lp_general['trading'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><b><?php esc_attr_e( 'DBA/Trading Name:', 'wplegalpages' ); ?></b></td><td><input type="text" name="lp-trading-name" value="<?php echo ! empty( $lp_general['trading'] ) ? esc_attr( $lp_general['trading'] ) : ''; ?>" /></td><td>[Trading Name]</td>
```

### ⚫ XSS — `admin/admin-settings-ver818.php:161` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -161 +161 @@
+				// FIX: esc_html( $lp_general['phone'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><b><?php esc_attr_e( 'Phone:', 'wplegalpages' ); ?></b></td><td><input type="text" size="30" name="lp-phone" value="<?php echo ! empty( $lp_general['phone'] ) ? esc_attr( $lp_general['phone'] ) : ''; ?>" /></td><td>[Phone]</td>
```

### ⚫ XSS — `admin/admin-settings-ver818.php:164` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -164 +164 @@
+				// FIX: esc_html( $lp_general['street'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><b><?php esc_attr_e( 'Street:', 'wplegalpages' ); ?></b></td><td><input type="text" size="30" name="lp-street" value="<?php echo ! empty( $lp_general['street'] ) ? esc_attr( $lp_general['street'] ) : ''; ?>" /></td><td>[Street]</td>
```

### ⚫ XSS — `admin/admin-settings-ver818.php:167` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -167 +167 @@
+				// FIX: esc_html( $lp_general['cityState'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><b><?php esc_attr_e( 'City, State, Zip code:', 'wplegalpages' ); ?></b></td><td><input type="text" size="30" name="lp-city-state" value="<?php echo ! empty( $lp_general['cityState'] ) ? esc_attr( $lp_general['cityState'] ) : ''; ?>" /></td><td>[City, State, Zip code]</td>
```

### ⚫ XSS — `admin/admin-settings-ver818.php:170` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -170 +170 @@
+				// FIX: esc_html( $lp_general['country'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><b><?php esc_attr_e( 'Country:', 'wplegalpages' ); ?></b></td><td><input type="text" size="30" name="lp-country" value="<?php echo ! empty( $lp_general['country'] ) ? esc_attr( $lp_general['country'] ) : ''; ?>" /></td><td>[Country]</td>
```

### ⚫ XSS — `admin/admin-settings-ver818.php:173` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -173 +173 @@
+				// FIX: esc_html( $lp_general['email'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><b><?php esc_attr_e( 'Email:', 'wplegalpages' ); ?></b></td><td><input type="email" size="30" name="lp-email" title="Please enter a valid email address" value="<?php echo ! empty( $lp_general['email'] ) ? esc_attr( $lp_general['email'] ) : esc_attr( get_option( 'admin_email' ) ); ?>" /></td><td>[Email]</td>
```

### ⚫ XSS — `admin/admin-settings-ver818.php:176` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -176 +176 @@
+				// FIX: esc_html( $lp_general['address'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><b><?php esc_attr_e( 'Address:', 'wplegalpages' ); ?></b></td><td><input type="text" size="30" name="lp-address" value="<?php echo ! empty( $lp_general['address'] ) ? esc_attr( $lp_general['address'] ) : ''; ?>" /></td><td>[Address]</td>
```

### ⚫ XSS — `admin/admin-settings-ver818.php:179` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin-settings-ver818.php
+++ b/admin/admin-settings-ver818.php
@@ -179 +179 @@
+				// FIX: esc_html( $lp_general['niche'] )   /* or esc_attr / wp_kses_post depending on context */
 				<td><b><?php esc_attr_e( 'Niche:', 'wplegalpages' ); ?></b></td> <td><input type="text" size="30" name="lp-niche" value="<?php echo ! empty( $lp_general['niche'] ) ? esc_attr( $lp_general['niche'] ) : ''; ?>" /></td> <td>[Niche]</td>
```

### ⚫ HEADER_INJECTION — `admin/class-wp-legal-pages-admin.php:194` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-wp-legal-pages-admin.php
+++ b/admin/class-wp-legal-pages-admin.php
@@ -194 +194 @@
+			// FIX: strip CR/LF and sanitize before header( $origin )
 			header( 'Access-Control-Allow-Origin: ' . esc_url_raw($origin));
```

---

```
======================================
Round Summary

Target:          wplegalpages
Version:         3.6.9
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 11
Root Cause:      <td><label class="switch"><input type="checkbox" <?php echo ( isset( $lp_general
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
