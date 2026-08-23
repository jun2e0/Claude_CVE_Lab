# Vulnerability Scan Report — `a1post-bg-shipping-for-woocommerce` v1.6.1

- Generated: 2026-08-23 03:00:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4c741cd5db42fe1831914ab230ae35810233f2f9d79a6119e0a304c00d5d995e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚫ likely_false_positive | 4 |

## Findings (candidates / confirmed)

### 🟠 XSS — `a1post-shipping-woo.php:49` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/a1post-shipping-woo.php
+++ b/a1post-shipping-woo.php
@@ -49 +49 @@
+    // FIX: esc_html( $e )   /* or esc_attr / wp_kses_post depending on context */
     echo '<script>var e=document.getElementById("'.$e.'");e.onsubmit=function(){if(document.getElementById("bulk-action-selector-top").value=="a1post_bulk_print")e.target="_blank";else e.target="";};</script>';
```

## Cross-verified false positives

### ⚫ SSRF — `a1post-shipping-woo.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/a1post-shipping-woo.php
+++ b/a1post-shipping-woo.php
@@ -122 +122 @@
+// FIX: wp_http_validate_url( $print ) + host allowlist before the request
 if (!empty($print)) $c = wp_remote_get("https://api.a1post.bg/print.php?track=$print&lbl=$lbl_type", $args);
```

### ⚫ SSRF — `a1post-shipping-woo.php:126` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/a1post-shipping-woo.php
+++ b/a1post-shipping-woo.php
@@ -126 +126 @@
+// FIX: wp_http_validate_url( $c ) + host allowlist before the request
 $c = wp_remote_post("https://api.a1post.bg", $args);
```

### ⚫ XSS — `a1post-shipping-woo.php:90` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/a1post-shipping-woo.php
+++ b/a1post-shipping-woo.php
@@ -90 +90 @@
+      // FIX: esc_html( $print )   /* or esc_attr / wp_kses_post depending on context */
       $print = !empty($_GET['print']) ? sanitize_text_field(wp_unslash($_GET['print'])) : '';
```

### ⚫ SSRF — `a1post-shipping-woo.php:122` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_remote_* (no validation)`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** sev:HIGH, body:returned
- **Axis:** `axes/ssrf`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). axis ssrf: UNSLASHED-REQUEST reaches an unvalidated wp_remote_* (no validation) from UNSLASHED-REQUEST in a1post_window, and the fetched body is returned to the caller (read-SSRF - the only shape Patchstack has accepted, see §H-7b)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          a1post-bg-shipping-for-woocommerce
Version:         1.6.1
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      1  FalsePositives(x-verified): 4
Root Cause:      echo '<script>var e=document.getElementById("'.$e.'");e.onsubmit=function(){if(d
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
