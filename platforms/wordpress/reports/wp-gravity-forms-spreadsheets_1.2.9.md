# Vulnerability Scan Report — `wp-gravity-forms-spreadsheets` v1.2.9

- Generated: 2026-07-29 00:02:27Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `831fa03c8cba3fec4248eb53adbf96937717a07615aacc80d796c44a30435c09`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 1 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `wp/crmperks-notices.php:19` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vxg_google_review_dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax review_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `templates/logs.php:284` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/logs.php
+++ b/templates/logs.php
@@ -284 +284 @@
+  // FIX: esc_html( $_REQUEST['start_date'] )   /* or esc_attr / wp_kses_post depending on context */
   <input type="text" name="start_date" placeholder="<?php esc_html_e('From Date','gravity-forms-googlesheets-crm') ?>" value="<?php if(isset($_REQUEST['start_date'])){echo esc_attr($this->post('start_date'));}?>" class="vxc_date crm_input_inline" style="width: 100px">
```

### ⚫ XSS — `templates/logs.php:285` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/templates/logs.php
+++ b/templates/logs.php
@@ -285 +285 @@
+  // FIX: esc_html( $_REQUEST['end_date'] )   /* or esc_attr / wp_kses_post depending on context */
   <input type="text" class="vxc_date crm_input_inline" value="<?php if(isset($_REQUEST['end_date'])){echo esc_attr($this->post('end_date'));}?>" placeholder="<?php esc_html_e('To Date','gravity-forms-googlesheets-crm') ?>" name="end_date"  style="width: 100px">
```

---

```
======================================
Round Summary

Target:          wp-gravity-forms-spreadsheets
Version:         1.2.9
Finding:         broken_access_control via authed-ajax:vxg_google_review_dismiss
Status:          authz_review
Candidates:      1  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_vxg_google_review_dismiss -> review_dismiss()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
