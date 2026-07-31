# Vulnerability Scan Report — `tawkto-live-chat` v0.9.3

- Generated: 2026-07-31 12:43:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a977a1f31cf57f97405caadbc78137466b7ec997527320f0b4128b2082ceff6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `tawkto.php:151` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/tawkto.php
+++ b/tawkto.php
@@ -151 +151 @@
+			// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 			$post_data = json_decode( file_get_contents( 'php://input' ), true );
```

### ⚫ LFI — `tawkto.php:210` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/tawkto.php
+++ b/tawkto.php
@@ -210 +210 @@
+			// FIX: use an allowlist; validate_file($post_data) and restrict to a known base dir
 			$post_data = json_decode( file_get_contents( 'php://input' ), true );
```

---

```
======================================
Round Summary

Target:          tawkto-live-chat
Version:         0.9.3
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
