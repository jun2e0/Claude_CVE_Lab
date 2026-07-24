# Vulnerability Scan Report — `wp-piwik` v1.1.9

- Generated: 2026-07-24 11:04:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cbcc2ddca08d50753b744e31d2e33472553a0da5f8f1de8af3949afe970cbe62`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `misc/track_ai_bot.php:33` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/misc/track_ai_bot.php
+++ b/misc/track_ai_bot.php
@@ -33 +33 @@
+	// FIX: use an allowlist; validate_file($_GET['mtm_esi']) and restrict to a known base dir
 	if ( isset( $_GET['mtm_esi'] ) ) { // executing via esi:include directive
```

### ⚪ LFI — `proxy/config.php:6` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/proxy/config.php
+++ b/proxy/config.php
@@ -6 +6 @@
+// FIX: use an allowlist; validate_file($wpRootDir) and restrict to a known base dir
 require ($wpRootDir.'wp-load.php');
```

### ⚪ LFI — `proxy/proxy.php:322` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/proxy/proxy.php
+++ b/proxy/proxy.php
@@ -322 +322 @@
+            // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
             $content = file_get_contents($url, 0, $ctx);
```

### ⚪ LFI — `proxy/proxy.php:324` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/proxy/proxy.php
+++ b/proxy/proxy.php
@@ -324 +324 @@
+            // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
             $content = @file_get_contents($url, 0, $ctx);
```

## Cross-verified false positives

### ⚫ LFI — `proxy/proxy.php:299` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/proxy/proxy.php
+++ b/proxy/proxy.php
@@ -299 +299 @@
+        // FIX: use an allowlist; validate_file($postBody) and restrict to a known base dir
         $postBody = file_get_contents("php://input");
```

---

```
======================================
Round Summary

Target:          wp-piwik
Version:         1.1.9
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 1
Root Cause:      if ( isset( $_GET['mtm_esi'] ) ) { // executing via esi:include directive
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
