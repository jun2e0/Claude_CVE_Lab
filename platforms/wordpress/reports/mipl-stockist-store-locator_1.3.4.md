# Vulnerability Scan Report — `mipl-stockist-store-locator` v1.3.4

- Generated: 2026-07-17 17:42:42Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `86dae40c21691a542ef57afa36f54a7dfeeb14b339bf576852846da1ee981cbd`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `include/class-mipl-core.php:545` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/class-mipl-core.php
+++ b/include/class-mipl-core.php
@@ -545 +545 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($url, $args);
```

### 🟡 SQLI — `include/class-mipl-stockist-stores.php:355` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/class-mipl-stockist-stores.php
+++ b/include/class-mipl-stockist-stores.php
@@ -355 +355 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $nearest_store_ids )   /* never interpolate raw */
 $nearest_store_ids = $wpdb->get_col($query);
```

### 🟡 SQLI — `include/class-mipl-stockist-stores.php:367` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/class-mipl-stockist-stores.php
+++ b/include/class-mipl-stockist-stores.php
@@ -367 +367 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $nearest_store_ids )   /* never interpolate raw */
 $nearest_store_ids = $wpdb->get_col($query);
```

### 🟡 DESERIALIZE — `include/class-mipl-stockist-stores.php:505` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/class-mipl-stockist-stores.php
+++ b/include/class-mipl-stockist-stores.php
@@ -505 +505 @@
+// FIX: json_decode($time) OR unserialize($time, ['allowed_classes' => false])
 $time = ( is_serialized($post_meta['_mipl_sl_opening_hours'][0])) ? unserialize($post_meta['_mipl_sl_opening_hours'][0]) : $post_meta['_mipl_sl_opening_hours'][0];
```

### 🟡 DESERIALIZE — `include/class-mipl-stockist-stores.php:508` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/class-mipl-stockist-stores.php
+++ b/include/class-mipl-stockist-stores.php
@@ -508 +508 @@
+// FIX: json_decode($social_media) OR unserialize($social_media, ['allowed_classes' => false])
 $social_media = (is_serialized($post_meta['_mipl_sl_social_media_link'][0])) ? unserialize($post_meta['_mipl_sl_social_media_link'][0]) : $post_meta['_mipl_sl_social_media_link'][0];
```

### 🟡 DESERIALIZE — `include/class-mipl-stockist-stores.php:588` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/include/class-mipl-stockist-stores.php
+++ b/include/class-mipl-stockist-stores.php
@@ -588 +588 @@
+// FIX: json_decode($value) OR unserialize($value, ['allowed_classes' => false])
 $value = !empty($store_meta[$meta_key][0]) ? maybe_unserialize($store_meta[$meta_key][0]) : '';
```

### 🔵 LFI — `include/class-mipl-sl-import-export-settings.php:185` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/include/class-mipl-sl-import-export-settings.php
+++ b/include/class-mipl-sl-import-export-settings.php
@@ -185 +185 @@
+       // FIX: use an allowlist; validate_file($settings) and restrict to a known base dir
        $settings = (array) json_decode( file_get_contents( $import_file ) );
```

---

```
======================================
Round Summary

Target:          mipl-stockist-store-locator
Version:         1.3.4
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post($url, $args);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
