# Vulnerability Scan Report — `xcloner-backup-and-restore` v4.8.7

- Generated: 2026-08-02 07:54:01Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `efed2c65e2dcf07a0d6a3a30d734dad3734598bd92c292b55217a590ec7ba1ff`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 4 |
| 🟡 likely_true_positive_semgrep | 6 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `lib/Xcloner_Restore.php:147` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/Xcloner_Restore.php
+++ b/lib/Xcloner_Restore.php
@@ -147 +147 @@
+            // FIX: use an allowlist; validate_file($blob) and restrict to a known base dir
             $blob = file_get_contents($_FILES['blob']['tmp_name']);
```

### 🟠 FILE_DELETE — `lib/Xcloner_Restore.php:153` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_delete_file with no sanitizer/guard on the path. Dataflow: FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/lib/Xcloner_Restore.php
+++ b/lib/Xcloner_Restore.php
@@ -153 +153 @@
+            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
             wp_delete_file($_FILES['blob']['tmp_name']);
```

### 🟠 LFI — `trunk/lib/Xcloner_Restore.php:147` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/trunk/lib/Xcloner_Restore.php
+++ b/trunk/lib/Xcloner_Restore.php
@@ -147 +147 @@
+            // FIX: use an allowlist; validate_file($blob) and restrict to a known base dir
             $blob = file_get_contents($_FILES['blob']['tmp_name']);
```

### 🟠 FILE_DELETE — `trunk/lib/Xcloner_Restore.php:153` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_delete_file`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_delete_file with no sanitizer/guard on the path. Dataflow: FILE_DELETE candidate via dataflow [multi-hop]: taint reaches wp_delete_file

**Suggested fix (diff):**

```diff
--- a/trunk/lib/Xcloner_Restore.php
+++ b/trunk/lib/Xcloner_Restore.php
@@ -153 +153 @@
+            // FIX: resolve with realpath() and require the result to stay inside a known base dir; allowlist the extension; gate with a capability check
             wp_delete_file($_FILES['blob']['tmp_name']);
```

### 🟡 XSS — `lib/Xcloner_Api.php:877` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/Xcloner_Api.php
+++ b/lib/Xcloner_Api.php
@@ -877 +877 @@
+// FIX: esc_html( $buffer )   /* or esc_attr / wp_kses_post depending on context */
 echo $buffer;
```

### 🟡 LFI — `lib/Xcloner_Restore.php:134` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/Xcloner_Restore.php
+++ b/lib/Xcloner_Restore.php
@@ -134 +134 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($target_file, "wb+");
```

### 🟡 LFI — `lib/Xcloner_Restore.php:192` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/Xcloner_Restore.php
+++ b/lib/Xcloner_Restore.php
@@ -192 +192 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($mysql_backup_file, "r");
```

### 🟡 XSS — `trunk/lib/Xcloner_Api.php:877` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/trunk/lib/Xcloner_Api.php
+++ b/trunk/lib/Xcloner_Api.php
@@ -877 +877 @@
+// FIX: esc_html( $buffer )   /* or esc_attr / wp_kses_post depending on context */
 echo $buffer;
```

### 🟡 LFI — `trunk/lib/Xcloner_Restore.php:134` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/trunk/lib/Xcloner_Restore.php
+++ b/trunk/lib/Xcloner_Restore.php
@@ -134 +134 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($target_file, "wb+");
```

### 🟡 LFI — `trunk/lib/Xcloner_Restore.php:192` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/trunk/lib/Xcloner_Restore.php
+++ b/trunk/lib/Xcloner_Restore.php
@@ -192 +192 @@
+// FIX: use an allowlist; validate_file($fp) and restrict to a known base dir
 $fp = fopen($mysql_backup_file, "r");
```

## Cross-verified false positives

### ⚫ SSRF — `lib/Xcloner.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/Xcloner.php
+++ b/lib/Xcloner.php
@@ -555 +555 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post("https://login.microsoftonline.com/common/oauth2/v2.0/token", array('body' => $parameters));
```

### ⚫ SSRF — `trunk/lib/Xcloner.php:555` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [precision:hardcoded_ssrf] request/redirect target is a hardcoded literal/constant host (not user-controlled). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/trunk/lib/Xcloner.php
+++ b/trunk/lib/Xcloner.php
@@ -555 +555 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post("https://login.microsoftonline.com/common/oauth2/v2.0/token", array('body' => $parameters));
```

---

```
======================================
Round Summary

Target:          xcloner-backup-and-restore
Version:         4.8.7
Finding:         lfi via file_get_contents
Status:          likely_true_positive
Candidates:      10  FalsePositives(x-verified): 2
Root Cause:      $blob = file_get_contents($_FILES['blob']['tmp_name']);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
