# Vulnerability Scan Report — `jobboardwp` v1.3.6

- Generated: 2026-07-25 02:20:53Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `7543d625adb4925500ab82d7061b555cb90dc0b047ea4343226ca972ed25ee55`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/ajax/class-employer.php:134` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `fopen`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches fopen, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/ajax/class-employer.php
+++ b/includes/ajax/class-employer.php
@@ -134 +134 @@
+					// FIX: use an allowlist; validate_file($in) and restrict to a known base dir
 					$in = @fopen( $tmp_name, 'rb' );
```

### 🔵 PATH_TRAVERSAL — `includes/ajax/class-employer.php:152` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches unlink, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/ajax/class-employer.php
+++ b/includes/ajax/class-employer.php
@@ -152 +152 @@
+					// FIX: sanitize_file_name( basename( $tmp_name ) ) + base-dir containment check
 					unlink( $tmp_name );
```

---

```
======================================
Round Summary

Target:          jobboardwp
Version:         1.3.6
Finding:         lfi via fopen
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $in = @fopen( $tmp_name, 'rb' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
