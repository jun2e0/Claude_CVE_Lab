# Vulnerability Scan Report — `visitors-traffic-real-time-statistics` v8.13

- Generated: 2026-08-02 05:04:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dd956b43898a1432a6611a17e34eeddfc544576c41545b8a97e925ecf6888f9d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 5 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 4 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `functions.php:2918` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -2918 +2918 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 $count = $wpdb->get_var($sql_query);
```

### 🟡 SQLI — `functions.php:2939` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -2939 +2939 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results($sql_query);
```

### 🟡 SQLI — `functions.php:3039` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -3039 +3039 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
 $count = $wpdb->get_var($sql);
```

### 🟡 SQLI — `functions.php:3060` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -3060 +3060 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $results )   /* never interpolate raw */
 $results = $wpdb->get_results($sql, OBJECT);
```

### 🟡 SQLI — `functions.php:3608` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -3608 +3608 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $result2 )   /* never interpolate raw */
 $result2 = $wpdb->get_results($sql2);
```

### 🔵 OPTIONS_WRITE — `functions.php:736` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -736 +736 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('ahcfree_geoip_enabled', $geo_enabled);
```

### 🔵 OPTIONS_WRITE — `functions.php:737` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -737 +737 @@
+        // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
         update_option('ahcfree_geoip_ext_fallback', $geo_fallback);
```

### 🔵 OPTIONS_WRITE — `functions.php:740` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -740 +740 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('ahcfree_geoip_account_id', sanitize_text_field(wp_unslash($_POST['ahcfree_geoip_account_id'])));
```

### 🔵 OPTIONS_WRITE — `functions.php:743` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/functions.php
+++ b/functions.php
@@ -743 +743 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option('ahcfree_geoip_license_key', sanitize_text_field(wp_unslash($_POST['ahcfree_geoip_license_key'])));
```

### ⚪ XSS — `overview.php:1148` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/overview.php
+++ b/overview.php
@@ -1148 +1148 @@
+                    // FIX: esc_html( $_POST['section'] )   /* or esc_attr / wp_kses_post depending on context */
                     class="search-panel <?php echo (isset($_POST['section']) && $_POST['section'] == "recent_visitor_by_ip") ? "open" : ''; ?>">
```

### ⚪ XSS — `overview.php:1395` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/overview.php
+++ b/overview.php
@@ -1395 +1395 @@
+                    // FIX: esc_html( $_POST['section'] )   /* or esc_attr / wp_kses_post depending on context */
                     class="search-panel <?php echo (isset($_POST['section']) && $_POST['section'] == "visit_time") ? "open" : ''; ?>">
```

### ⚪ XSS — `overview.php:1547` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/overview.php
+++ b/overview.php
@@ -1547 +1547 @@
+                // FIX: esc_html( $_POST['section'] )   /* or esc_attr / wp_kses_post depending on context */
                 <div class="search-panel <?php echo (isset($_POST['section']) && $_POST['section'] == "lastest_search") ? "open" : ''; ?>">
```

### ⚪ XSS — `overview.php:1632` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/overview.php
+++ b/overview.php
@@ -1632 +1632 @@
+                    // FIX: esc_html( $_POST['section'] )   /* or esc_attr / wp_kses_post depending on context */
                     class="search-panel <?php echo (isset($_POST['section']) && $_POST['section'] == "traffic_sources") ? "open" : ''; ?>">
```

## Cross-verified false positives

### ⚫ XSS — `overview.php:1639` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/overview.php
+++ b/overview.php
@@ -1639 +1639 @@
+                            // FIX: esc_html( $_POST['from_dt'] )   /* or esc_attr / wp_kses_post depending on context */
                             value="<?php echo isset($_POST['from_dt']) ? esc_attr(ahc_free_sanitize_text_or_array_field($_POST['from_dt'])) : ''; ?>" />
```

### ⚫ XSS — `overview.php:1642` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/overview.php
+++ b/overview.php
@@ -1642 +1642 @@
+                            // FIX: esc_html( $_POST['to_dt'] )   /* or esc_attr / wp_kses_post depending on context */
                             value="<?php echo isset($_POST['to_dt']) ? esc_attr(ahc_free_sanitize_text_or_array_field($_POST['to_dt'])) : ''; ?>" />
```

---

```
======================================
Round Summary

Target:          visitors-traffic-real-time-statistics
Version:         8.13
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      13  FalsePositives(x-verified): 2
Root Cause:      $count = $wpdb->get_var($sql_query);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
