# Vulnerability Scan Report — `import-shopify-to-wp` v1.1.0

- Generated: 2026-09-20 00:46:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1cf9013d1dbac23df7f1aecba846c5a6a1c7974f94b1aaa5775265790aa64bdb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 5 |

## Cross-verified false positives

### ⚫ LFI — `app/Plugins/Installer.php:31` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Plugins/Installer.php
+++ b/app/Plugins/Installer.php
@@ -31 +31 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = file_get_contents('php://input');
```

### ⚫ LFI — `app/Plugins/Installer.php:80` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Plugins/Installer.php
+++ b/app/Plugins/Installer.php
@@ -80 +80 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = file_get_contents('php://input');
```

### ⚫ LFI — `app/Process/Importer.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Process/Importer.php
+++ b/app/Process/Importer.php
@@ -28 +28 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = file_get_contents('php://input');
```

### ⚫ LFI — `app/Process/Importer.php:129` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Process/Importer.php
+++ b/app/Process/Importer.php
@@ -129 +129 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = file_get_contents('php://input');
```

### ⚫ LFI — `app/Process/Importer.php:274` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Process/Importer.php
+++ b/app/Process/Importer.php
@@ -274 +274 @@
+        // FIX: use an allowlist; validate_file($request_body) and restrict to a known base dir
         $request_body = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          import-shopify-to-wp
Version:         1.1.0
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 5
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
