# Vulnerability Scan Report — `wck-custom-fields-and-custom-post-types-creator` v2.3.9

- Generated: 2026-07-22 10:22:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dff547cf6d927b95f779b62ddb6087d721d65d4653a6fcc8720281f00e4753eb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

## Cross-verified false positives

### ⚫ DESERIALIZE — `wck-cfc.php:1157` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wck-cfc.php
+++ b/wck-cfc.php
@@ -1157 +1157 @@
+// FIX: json_decode($meta_value) OR unserialize($meta_value, ['allowed_classes' => false])
 $meta_value = maybe_unserialize( $meta_value );
```

### ⚫ XSS — `wordpress-creation-kit-api/wordpress-creation-kit.php:1507` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/wordpress-creation-kit-api/wordpress-creation-kit.php
+++ b/wordpress-creation-kit-api/wordpress-creation-kit.php
@@ -1507 +1507 @@
+            // FIX: esc_html( $_GET['wckerrormessages'] )   /* or esc_attr / wp_kses_post depending on context */
             echo '<script type="text/javascript">alert("'. str_replace( '%0A', '\n', esc_js( urldecode( base64_decode(  sanitize_text_field( $_GET['wckerrormessages'] ) ) ) ) ) .'")</script>'; //phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped --it is escaped
```

---

```
======================================
Round Summary

Target:          wck-custom-fields-and-custom-post-types-creator
Version:         2.3.9
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
