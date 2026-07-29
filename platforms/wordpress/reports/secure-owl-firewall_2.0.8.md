# Vulnerability Scan Report — `secure-owl-firewall` v2.0.8

- Generated: 2026-07-29 23:17:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e0d2b69c1aa13186e93010f88693a08ab9a627a51709bd58ec36396d448763c8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `sswaf.php:654` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches file_put_contents

**Suggested fix (diff):**

```diff
--- a/sswaf.php
+++ b/sswaf.php
@@ -654 +654 @@
+// FIX: sanitize_file_name( basename( $log_file ) ) + base-dir containment check
 @file_put_contents( $log_file, $entry, FILE_APPEND | LOCK_EX );
```

## Cross-verified false positives

### ⚫ LFI — `sswaf.php:926` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/sswaf.php
+++ b/sswaf.php
@@ -926 +926 @@
+	// FIX: use an allowlist; validate_file($body) and restrict to a known base dir
 	$body = file_get_contents( 'php://input', false, null, 0, $max + 1 );
```

---

```
======================================
Round Summary

Target:          secure-owl-firewall
Version:         2.0.8
Finding:         path_traversal via file_put_contents
Status:          likely_true_positive_dataflow
Candidates:      1  FalsePositives(x-verified): 1
Root Cause:      @file_put_contents( $log_file, $entry, FILE_APPEND | LOCK_EX );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
