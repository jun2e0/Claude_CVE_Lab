# Vulnerability Scan Report — `speedycache` v1.4.0

- Generated: 2026-07-23 01:34:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f03d167f65cfe481eb6a3f901ae6b6dadf3e815991c10af103e7be973b3dae89`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 LFI — `main/advanced-cache.php:173` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/main/advanced-cache.php
+++ b/main/advanced-cache.php
@@ -173 +173 @@
+	// FIX: use an allowlist; validate_file($cache_path) and restrict to a known base dir
 	readfile($cache_path. '/'.$file_name . $serving_gz);
```

### 🟢 HEADER_INJECTION — `main/advanced-cache.php:162` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/main/advanced-cache.php
+++ b/main/advanced-cache.php
@@ -162 +162 @@
+// FIX: strip CR/LF and sanitize before header( $cache_created_at )
 header('Last-Modified: ' . gmdate( 'D, d M Y H:i:s', $cache_created_at) . ' GMT');
```

### 🔵 LFI — `main/ajax.php:631` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/main/ajax.php
+++ b/main/ajax.php
@@ -631 +631 @@
+		// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 		$file_contents = file_get_contents($imported_file);
```

---

```
======================================
Round Summary

Target:          speedycache
Version:         1.4.0
Finding:         lfi via readfile
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      readfile($cache_path. '/'.$file_name . $serving_gz);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
