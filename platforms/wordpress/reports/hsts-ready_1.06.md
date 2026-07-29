# Vulnerability Scan Report — `hsts-ready` v1.06

- Generated: 2026-07-29 02:28:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `12f35ffa77711de24be94aa316da1769e884a11411af25a1dee769e17079a544`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟠 HEADER_INJECTION — `hsts_ready.php:125` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches header with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [second-order stored->read]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/hsts_ready.php
+++ b/hsts_ready.php
@@ -125 +125 @@
+    	// FIX: strip CR/LF and sanitize before header( $expire )
     	@header("strict-transport-security: max-age=".(int)$expire."; preload; ".($subdomains == true ? 'includeSubDomains' : ''));
```

### 🔵 LFI — `hsts_ready.php:190` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches include/require, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/hsts_ready.php
+++ b/hsts_ready.php
@@ -190 +190 @@
+		// FIX: use an allowlist; validate_file($subdomains) and restrict to a known base dir
 		<label for="hsts_ready_subdomains">HSTS include subdomains?</label> <input type="checkbox" name="hsts_ready_subdomains" id="hsts_ready_subdomains" value="1" '.($subdomains == true ? 'checked="checked"' : '').' />
```

---

```
======================================
Round Summary

Target:          hsts-ready
Version:         1.06
Finding:         header_injection via header
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      @header("strict-transport-security: max-age=".(int)$expire."; preload; ".($subdo
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
