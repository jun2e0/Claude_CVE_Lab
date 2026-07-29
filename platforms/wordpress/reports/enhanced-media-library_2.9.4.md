# Vulnerability Scan Report — `enhanced-media-library` v2.9.4

- Generated: 2026-07-29 12:01:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2f2dc21268ff8902b89930e1d4f8a894b59169bd2645785d23a0ca740821b3d0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `core/options-pages.php:1306` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/core/options-pages.php
+++ b/core/options-pages.php
@@ -1306 +1306 @@
+    // FIX: use an allowlist; validate_file($json_data) and restrict to a known base dir
     $json_data = file_get_contents( $import_file['tmp_name'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `core/options-pages.php:1126` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eml-apply-settings-to-network`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax wpuxss_eml_apply_settings_to_network() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `core/options-pages.php:2948` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:eml-admin-notice-dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Authenticated ajax wpuxss_eml_admin_notice_dismiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ SQLI — `core/taxonomies.php:1231` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/taxonomies.php
+++ b/core/taxonomies.php
@@ -1231 +1231 @@
+        // FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
         $count += (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $wpdb->term_relationships, $wpdb->posts p1 WHERE p1.ID = $wpdb->term_relationships.object_id AND post_type = 'attachment' AND ( post_status = 'publish' OR post_status = 'inherit' ) AND term_taxonomy_id = %d", $term ) );
```

### ⚫ SQLI — `core/taxonomies.php:1270` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_var`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/core/taxonomies.php
+++ b/core/taxonomies.php
@@ -1270 +1270 @@
+            // FIX: $wpdb->prepare( "... WHERE col = %s", $count )   /* never interpolate raw */
             $count += (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM $wpdb->term_relationships, $wpdb->posts WHERE $wpdb->posts.ID = $wpdb->term_relationships.object_id AND post_status = 'publish' AND post_type IN ('" . implode("', '", $object_types ) . "') AND term_taxonomy_id = %d", $term ) );
```

---

```
======================================
Round Summary

Target:          enhanced-media-library
Version:         2.9.4
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      $json_data = file_get_contents( $import_file['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
