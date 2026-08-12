# Vulnerability Scan Report — `woo-bought-together` v7.8.6

- Generated: 2026-08-12 05:16:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b0836b791b6fb6d90dfcadeddcb0931de8b5f4f3f120bbb680f0f635c4e94448`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 XSS — `includes/class-backend.php:2059` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-backend.php
+++ b/includes/class-backend.php
@@ -2059 +2059 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output;
```

### 🔵 PLUGIN_INSTALL — `includes/wpc-core/class-wpc-kit.php:52` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches activate_plugin, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wpc-core/class-wpc-kit.php
+++ b/includes/wpc-core/class-wpc-kit.php
@@ -52 +52 @@
+                // FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
                 activate_plugin( sanitize_text_field( wp_unslash( $_GET['plugin'] ?? '' ) ), '', false, true );
```

## Cross-verified false positives

### ⚫ SQLI — `includes/class-woobt.php:2326` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wpdb->get_col`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/class-woobt.php
+++ b/includes/class-woobt.php
@@ -2326 +2326 @@
+                // FIX: $wpdb->prepare( "... WHERE col = %s", $ids )   /* never interpolate raw */
                 $ids = $wpdb->get_col( $wpdb->prepare( "SELECT post_id FROM $wpdb->postmeta WHERE meta_key='_sku' AND meta_value = %s;", $sku ) );
```

---

```
======================================
Round Summary

Target:          woo-bought-together
Version:         7.8.6
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      echo $output;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
