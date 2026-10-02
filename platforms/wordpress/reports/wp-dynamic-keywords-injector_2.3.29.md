# Vulnerability Scan Report — `wp-dynamic-keywords-injector` v2.3.29

- Generated: 2026-10-02 02:36:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4f0bc603f88f4b8f73ad65ee7b4ae8c1c8dcac3f9b0478e19cba78edcefe0f14`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `wp-dynamic-keywords-injector.php:426` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-dynamic-keywords-injector.php
+++ b/wp-dynamic-keywords-injector.php
@@ -426 +426 @@
+        // FIX: esc_html( $url_parts[0] )   /* or esc_attr / wp_kses_post depending on context */
         echo str_replace ( get_page_link() , $url_parts[0].$appn, $rel_content ) ;
```

### 🔵 OPTIONS_WRITE — `wp-dynamic-keywords-injector.php:493` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/wp-dynamic-keywords-injector.php
+++ b/wp-dynamic-keywords-injector.php
@@ -493 +493 @@
+            // FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
             update_option( 'srx-whitelist-kwd-box', sanitize_text_field($srx_whitelist_kwd_box) );
```

### 🔶 XSS — `wp-dynamic-keywords-injector.php:426` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** render:site-wide
- **Axis:** `axes/xss`
- **Rationale (cross-verification):** axis xss: unescaped REFLECTED value rendered site-wide (reach=FRONTEND, key=None)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-dynamic-keywords-injector
Version:         2.3.29
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo str_replace ( get_page_link() , $url_parts[0].$appn, $rel_content ) ;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
