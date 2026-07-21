# Vulnerability Scan Report — `seo-repair-kit` v2.1.8

- Generated: 2026-07-19 07:54:28Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e8c462bb3f7b292743a9ed778c1a4dea3a5cc162b749c54863272abe17ba8014`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 3 |
| 🟢 likely_true_positive_dataflow | 5 |
| ⚫ likely_false_positive | 6 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `admin/class-seo-repair-kit-404-manager.php:174` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-seo-repair-kit-404-manager.php
+++ b/admin/class-seo-repair-kit-404-manager.php
@@ -174 +174 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $logs )   /* never interpolate raw */
 $logs = $this->db_404->get_results(
```

### 🟡 SQLI — `admin/class-seo-repair-kit-link-scanner.php:630` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-seo-repair-kit-link-scanner.php
+++ b/admin/class-seo-repair-kit-link-scanner.php
@@ -630 +630 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $logs )   /* never interpolate raw */
 $logs = $this->db_404->get_results( "SELECT * FROM $table_name $where_sql ORDER BY $orderby $order" ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
```

### 🟡 LFI — `admin/class-seo-repair-kit-redirection.php:2986` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-seo-repair-kit-redirection.php
+++ b/admin/class-seo-repair-kit-redirection.php
@@ -2986 +2986 @@
+// FIX: use an allowlist; validate_file($filepath) and restrict to a known base dir
 readfile($filepath);
```

### 🟢 XSS — `admin/meta-manager/class-seo-repair-kit-meta-manager-advanced.php:352` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta-manager/class-seo-repair-kit-meta-manager-advanced.php
+++ b/admin/meta-manager/class-seo-repair-kit-meta-manager-advanced.php
@@ -352 +352 @@
+// FIX: esc_html( $use_default )   /* or esc_attr / wp_kses_post depending on context */
 <div class="srk-default-mode-message <?php echo $use_default === '1' ? 'show' : ''; ?>">
```

### 🟢 XSS — `admin/meta-manager/class-seo-repair-kit-meta-manager-advanced.php:367` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta-manager/class-seo-repair-kit-meta-manager-advanced.php
+++ b/admin/meta-manager/class-seo-repair-kit-meta-manager-advanced.php
@@ -367 +367 @@
+// FIX: esc_html( $use_default )   /* or esc_attr / wp_kses_post depending on context */
 style="<?php echo $use_default === '1' ? 'display: none;' : ''; ?>">
```

### 🟢 XSS — `admin/meta-manager/class-seo-repair-kit-meta-manager-global.php:246` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta-manager/class-seo-repair-kit-meta-manager-global.php
+++ b/admin/meta-manager/class-seo-repair-kit-meta-manager-global.php
@@ -246 +246 @@
+// FIX: esc_html( $separator )   /* or esc_attr / wp_kses_post depending on context */
 <?php echo ( ! in_array( $separator, array_keys( $separators ), true ) && ! in_array( $separator, array_keys( $more_separators ), true ) ) ? 'checked' : ''; ?>>
```

### 🟢 XSS — `admin/meta-manager/class-seo-repair-kit-meta-manager-global.php:253` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta-manager/class-seo-repair-kit-meta-manager-global.php
+++ b/admin/meta-manager/class-seo-repair-kit-meta-manager-global.php
@@ -253 +253 @@
+// FIX: esc_html( $separator )   /* or esc_attr / wp_kses_post depending on context */
 style="<?php echo ( ! in_array( $separator, array_keys( $separators ), true ) && ! in_array( $separator, array_keys( $more_separators ), true ) ) ? 'display: block;' : 'display: none;'; ?>">
```

### 🟢 XSS — `admin/meta-manager/class-seo-repair-kit-meta-manager-main.php:986` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/meta-manager/class-seo-repair-kit-meta-manager-main.php
+++ b/admin/meta-manager/class-seo-repair-kit-meta-manager-main.php
@@ -986 +986 @@
+// FIX: esc_html( $srk_active_tab )   /* or esc_attr / wp_kses_post depending on context */
 class="nav-tab <?php echo $srk_active_tab === $srk_key ? 'nav-tab-active' : ''; ?>">
```

## Cross-verified false positives

### ⚫ SQLI — `admin/class-seo-repair-kit-redirection.php:2778` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-seo-repair-kit-redirection.php
+++ b/admin/class-seo-repair-kit-redirection.php
@@ -2778 +2778 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $this->db_srkitredirection->query(
```

### ⚫ SQLI — `admin/class-seo-repair-kit-redirection.php:2783` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-seo-repair-kit-redirection.php
+++ b/admin/class-seo-repair-kit-redirection.php
@@ -2783 +2783 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $this->db_srkitredirection->query(
```

### ⚫ SQLI — `admin/class-seo-repair-kit-redirection.php:2788` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-seo-repair-kit-redirection.php
+++ b/admin/class-seo-repair-kit-redirection.php
@@ -2788 +2788 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $this->db_srkitredirection->query(
```

### ⚫ SQLI — `admin/class-seo-repair-kit-redirection.php:2798` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-seo-repair-kit-redirection.php
+++ b/admin/class-seo-repair-kit-redirection.php
@@ -2798 +2798 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result )   /* never interpolate raw */
 $result = $this->db_srkitredirection->query(
```

### ⚫ XSS — `admin/class-seo-repair-kit-redirection.php:662` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/class-seo-repair-kit-redirection.php
+++ b/admin/class-seo-repair-kit-redirection.php
@@ -662 +662 @@
+                        // FIX: esc_html( $_GET['source_url'] )   /* or esc_attr / wp_kses_post depending on context */
                         <input type="text" id="source_url" name="source_url" placeholder="/old-page/" value="<?php echo isset( $_GET['source_url'] ) ? esc_attr( urldecode( $_GET['source_url'] ) ) : ''; ?>" />
```

### ⚫ XSS — `includes/class-seo-repair-kit-gutenberg-integration.php:339` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-seo-repair-kit-gutenberg-integration.php
+++ b/includes/class-seo-repair-kit-gutenberg-integration.php
@@ -339 +339 @@
+                // FIX: esc_html( $advanced_settings )   /* or esc_attr / wp_kses_post depending on context */
                 <input type="hidden" id="srk_advanced_settings" value="<?php echo esc_attr( wp_json_encode( $advanced_settings ) ); ?>" disabled="disabled">
```

---

```
======================================
Round Summary

Target:          seo-repair-kit
Version:         2.1.8
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      8  FalsePositives(x-verified): 6
Root Cause:      $logs = $this->db_404->get_results(
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
