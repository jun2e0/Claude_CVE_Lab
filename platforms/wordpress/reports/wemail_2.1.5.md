# Vulnerability Scan Report — `wemail` v2.1.5

- Generated: 2026-07-22 10:06:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ebb68eb2e9a3701842e8a68e20bdfa6e72dcf2b0cc035740a427e846d455d233`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 7 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/Rest/ERP.php:84` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/Rest/ERP.php
+++ b/includes/Rest/ERP.php
@@ -84 +84 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         $include  = $request->get_param( 'include' );
```

### 🟠 LFI — `includes/Rest/ERP.php:107` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/Rest/ERP.php
+++ b/includes/Rest/ERP.php
@@ -107 +107 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if ( ! empty( $include ) ) {
```

### 🟠 LFI — `includes/Rest/ERP.php:108` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/Rest/ERP.php
+++ b/includes/Rest/ERP.php
@@ -108 +108 @@
+            // FIX: use an allowlist; validate_file($query) and restrict to a known base dir
             $query = $query->whereIn( 'people.id', $include );
```

### 🟠 LFI — `includes/Rest/WP.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/Rest/WP.php
+++ b/includes/Rest/WP.php
@@ -166 +166 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         $include = $request->get_param( 'include' );
```

### 🟠 LFI — `includes/Rest/WP.php:175` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/Rest/WP.php
+++ b/includes/Rest/WP.php
@@ -175 +175 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if ( empty( $include ) ) {
```

### 🟠 LFI — `includes/Rest/WP.php:186` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/Rest/WP.php
+++ b/includes/Rest/WP.php
@@ -186 +186 @@
+        // FIX: use an allowlist; validate_file($include) and restrict to a known base dir
         if ( ! empty( $include ) ) {
```

### 🟠 LFI — `includes/Rest/WP.php:187` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/Rest/WP.php
+++ b/includes/Rest/WP.php
@@ -187 +187 @@
+            // FIX: use an allowlist; validate_file($args['include']) and restrict to a known base dir
             $args['include'] = $include;
```

## Cross-verified false positives

### ⚫ XSS — `includes/FrontEnd/FormOptIn.php:98` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/FrontEnd/FormOptIn.php
+++ b/includes/FrontEnd/FormOptIn.php
@@ -98 +98 @@
+                // FIX: esc_html( $_POST['wemail_form_opt_in'] )   /* or esc_attr / wp_kses_post depending on context */
                 <input id="wemail_form_opt_in" <?php /** phpcs:ignore WordPress.Security.NonceVerification.Missing **/ echo isset( $_POST['wemail_form_opt_in'] ) ? 'checked' : ''; ?> type="checkbox" name="wemail_form_opt_in">
```

### ⚫ XSS — `includes/FrontEnd/FormOptIn.php:112` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/FrontEnd/FormOptIn.php
+++ b/includes/FrontEnd/FormOptIn.php
@@ -112 +112 @@
+                    // FIX: esc_html( $_POST['wemail_form_opt_in'] )   /* or esc_attr / wp_kses_post depending on context */
                     <input id="wemail_form_opt_in" <?php /** phpcs:ignore WordPress.Security.NonceVerification.Missing **/ echo isset( $_POST['wemail_form_opt_in'] ) ? 'checked' : ''; ?> type="checkbox" name="wemail_form_opt_in">
```

### ⚫ HEADER_INJECTION — `includes/Core/Sync/Ecommerce/RevenueTrack.php:46` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/Core/Sync/Ecommerce/RevenueTrack.php
+++ b/includes/Core/Sync/Ecommerce/RevenueTrack.php
@@ -46 +46 @@
+        // FIX: strip CR/LF and sanitize before header( $_GET[ self::TRACKING_KEY ] )
         setcookie( self::TRACKING_KEY, sanitize_text_field( wp_unslash( $_GET[ self::TRACKING_KEY ] ) ), strtotime( '+2 day' ), '/' );
```

---

```
======================================
Round Summary

Target:          wemail
Version:         2.1.5
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 3
Root Cause:      $include  = $request->get_param( 'include' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
