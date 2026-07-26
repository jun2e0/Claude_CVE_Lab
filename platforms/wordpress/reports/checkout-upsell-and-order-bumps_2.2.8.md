# Vulnerability Scan Report — `checkout-upsell-and-order-bumps` v2.2.8

- Generated: 2026-07-26 13:35:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `12f58f596aaa0c13c86c383f542bb1a5b3b126316a1837bb198343045a904bd0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 RCE — `app/Helpers/Input.php:120` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/app/Helpers/Input.php
+++ b/app/Helpers/Input.php
@@ -120 +120 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sanitize_callbacks[$type] ) + allowlist
 return call_user_func(self::$sanitize_callbacks[$type], $value);
```

### ⚪ XSS — `app/Views/Admin/Page.php:107` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Views/Admin/Page.php
+++ b/app/Views/Admin/Page.php
@@ -107 +107 @@
+         // FIX: esc_html( $is_campaign_tab )   /* or esc_attr / wp_kses_post depending on context */
          style="<?php echo ($is_campaign_tab || $is_engine_tab) ? 'display: none;' : ''; ?>">
```

## Cross-verified false positives

### ⚫ LFI — `app/Helpers/Input.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Helpers/Input.php
+++ b/app/Helpers/Input.php
@@ -85 +85 @@
+            // FIX: use an allowlist; validate_file($body) and restrict to a known base dir
             $body = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          checkout-upsell-and-order-bumps
Version:         2.2.8
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      return call_user_func(self::$sanitize_callbacks[$type], $value);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
