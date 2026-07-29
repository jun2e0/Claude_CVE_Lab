# Vulnerability Scan Report — `woo-zoho` v1.6.2

- Generated: 2026-07-29 04:32:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f06248c94907b37fa3a46565e0cce4393807974bffc79fcc58238600b215bce5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 OPEN_REDIRECT — `includes/plugin-pages.php:1909` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** 2 engines agree input reaches wp_redirect, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/plugin-pages.php
+++ b/includes/plugin-pages.php
@@ -1909 +1909 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $redir, home_url() ) )
 wp_redirect($redir.'&'.$this->id.'_msg=1');
```

## Cross-verified false positives

### ⚫ XSS — `templates/log-entries.php:256` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/log-entries.php
+++ b/templates/log-entries.php
@@ -256 +256 @@
+  // FIX: esc_html( $_REQUEST['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
   <input type="text" name="start_date" placeholder="<?php esc_html_e('From Date','woo-zoho') ?>" value="<?php if(isset($_REQUEST['start_date'])){echo esc_attr($this->post('start_date'));}?>" class="vxc_date crm_input_inline" style="width: 100px">
```

### ⚫ XSS — `templates/log-entries.php:257` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/log-entries.php
+++ b/templates/log-entries.php
@@ -257 +257 @@
+  // FIX: esc_html( $_REQUEST['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
   <input type="text" class="vxc_date crm_input_inline" value="<?php if(isset($_REQUEST['end_date'])){echo esc_attr($this->post('end_date'));}?>" placeholder="<?php esc_html_e('To Date','woo-zoho') ?>" name="end_date"  style="width: 100px">
```

---

```
======================================
Round Summary

Target:          woo-zoho
Version:         1.6.2
Finding:         open_redirect via wp_redirect
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      wp_redirect($redir.'&'.$this->id.'_msg=1');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
