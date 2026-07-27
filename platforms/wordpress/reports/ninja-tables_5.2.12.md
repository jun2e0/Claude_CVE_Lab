# Vulnerability Scan Report — `ninja-tables` v5.2.12

- Generated: 2026-07-27 06:41:23Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `745153573efcaf33ac79ded1bceaba7744f74b93016c4ab4a2360c037563fb9e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `app/Http/Controllers/ImportController.php:352` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/ImportController.php
+++ b/app/Http/Controllers/ImportController.php
@@ -352 +352 @@
+                // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
                 $data   = file_get_contents($tmpName);
```

### 🟠 LFI — `app/Http/Controllers/ImportController.php:464` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/ImportController.php
+++ b/app/Http/Controllers/ImportController.php
@@ -464 +464 @@
+        // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
         $content = json_decode(file_get_contents($tmpName), true);
```

### 🟠 LFI — `app/Http/Controllers/ImportController.php:498` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/ImportController.php
+++ b/app/Http/Controllers/ImportController.php
@@ -498 +498 @@
+        // FIX: use an allowlist; validate_file($parsedContent) and restrict to a known base dir
         $parsedContent = file_get_contents($tmpName);
```

### 🟠 LFI — `app/Http/Controllers/ImportController.php:688` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [second-order stored->read]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Http/Controllers/ImportController.php
+++ b/app/Http/Controllers/ImportController.php
@@ -688 +688 @@
+                // FIX: use an allowlist; validate_file($data) and restrict to a known base dir
                 $data   = file_get_contents($tmpName);
```

### 🟠 LFI — `app/Traits/ImportTrait.php:132` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Traits/ImportTrait.php
+++ b/app/Traits/ImportTrait.php
@@ -132 +132 @@
+        // FIX: use an allowlist; validate_file($tmpName) and restrict to a known base dir
         return json_decode(file_get_contents($tmpName), true);
```

### 🟡 SSRF — `app/Hooks/Handlers/DeactivationHandler.php:156` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/DeactivationHandler.php
+++ b/app/Hooks/Handlers/DeactivationHandler.php
@@ -156 +156 @@
+// FIX: wp_http_validate_url( $apiUrl ) + host allowlist before the request
 wp_remote_post(static::$apiUrl, array(
```

### 🟢 PATH_TRAVERSAL — `app/Library/Csv/AbstractCsv.php:155` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `fwrite`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [interprocedural (param $str)]: taint reaches fwrite

**Suggested fix (diff):**

```diff
--- a/app/Library/Csv/AbstractCsv.php
+++ b/app/Library/Csv/AbstractCsv.php
@@ -155 +155 @@
+// FIX: sanitize_file_name( basename( $file ) ) + base-dir containment check
 $file->fwrite(static::customValidateString($str));
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Modules/Lead/LeadFlow.php:26` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ninja_table_lead_optin`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax leadOptinAction() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Hooks/Handlers/NoticeHandler.php:24` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:ninja_tables_dismiss_admin_notices`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax handleDismissNotice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ninja-tables
Version:         5.2.12
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      9  FalsePositives(x-verified): 0
Root Cause:      $data   = file_get_contents($tmpName);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
