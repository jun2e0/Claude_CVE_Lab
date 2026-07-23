# Vulnerability Scan Report — `enhanced-tooltipglossary` v4.5.5

- Generated: 2026-07-23 10:44:39Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `bd43e711a4d5c5419cae0adaa087d7ca4686216de8bd1fd3904f266a72a99482`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `package/cminds-free.php:2896` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -2896 +2896 @@
+            // FIX: esc_html( $_POST['cminds-sysinfo'] )   /* or esc_attr / wp_kses_post depending on context */
             echo wp_strip_all_tags($_POST['cminds-sysinfo']);
```

### ⚪ OPEN_REDIRECT — `package/cminds-free.php:129` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/package/cminds-free.php
+++ b/package/cminds-free.php
@@ -129 +129 @@
+                    // FIX: wp_safe_redirect( wp_validate_redirect( $url, home_url() ) )
                     wp_redirect($url);
```

---

```
======================================
Round Summary

Target:          enhanced-tooltipglossary
Version:         4.5.5
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo wp_strip_all_tags($_POST['cminds-sysinfo']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
