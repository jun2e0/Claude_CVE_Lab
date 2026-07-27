# Vulnerability Scan Report — `forms-for-campaign-monitor` v2.9.2

- Generated: 2026-07-27 09:35:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4704677ac482fa5b12227847039391ab5046311ae1156b319681718574f4f1fc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `forms/core/Ajax.php:288` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/forms/core/Ajax.php
+++ b/forms/core/Ajax.php
@@ -288 +288 @@
+                // FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
                 echo sprintf("<div style='text-align: center; padding: 2em;'>%s<br><br>Click here to <a href='%s'>go back</a></div>", Security::sanitize($response->success_message), Security::sanitize($redirectUrl));
```

### 🟡 XSS — `forms/views/public/formLayout.php:1206` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/forms/views/public/formLayout.php
+++ b/forms/views/public/formLayout.php
@@ -1206 +1206 @@
+// FIX: esc_html( $updatedCampaignMonitorViewedIds )   /* or esc_attr / wp_kses_post depending on context */
 cmApp_signup_writeCookie("campaignMonitorViewedIds", "<?php echo Security::sanitize($updatedCampaignMonitorViewedIds); ?>");
```

### 🟢 OPEN_REDIRECT — `forms/core/Application.php:111` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/forms/core/Application.php
+++ b/forms/core/Application.php
@@ -111 +111 @@
+// FIX: wp_safe_redirect( wp_validate_redirect( $authorizeUrl, home_url() ) )
 \wp_redirect($authorizeUrl);
```

### 🟢 XSS — `forms/core/Log.php:142` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `print_r`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [interprocedural (param $message)]: taint reaches print_r

**Suggested fix (diff):**

```diff
--- a/forms/core/Log.php
+++ b/forms/core/Log.php
@@ -142 +142 @@
+// FIX: esc_html( $message )   /* or esc_attr / wp_kses_post depending on context */
 $message = '['.$date.'] ' . print_r($message, true) . PHP_EOL;
```

### 🟢 PATH_TRAVERSAL — `forms/core/Log.php:144` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $message)]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/forms/core/Log.php
+++ b/forms/core/Log.php
@@ -144 +144 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 file_put_contents($file,  $message, $option);
```

## Cross-verified false positives

### ⚫ LFI — `forms/core/Application.php:92` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/forms/core/Application.php
+++ b/forms/core/Application.php
@@ -92 +92 @@
+        // FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
         $fileContent = file_get_contents("php://input");
```

---

```
======================================
Round Summary

Target:          forms-for-campaign-monitor
Version:         2.9.2
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      echo sprintf("<div style='text-align: center; padding: 2em;'>%s<br><br>Click her
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
