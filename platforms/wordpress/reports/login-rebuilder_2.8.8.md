# Vulnerability Scan Report — `login-rebuilder` v2.8.8

- Generated: 2026-08-06 01:14:36Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `75efbf68cef4c325411955d537ff6f44dad9fc4e955f6518fb3a1fddb8053a69`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🔵 RCE — `login-rebuilder.php:1406` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches extract, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/login-rebuilder.php
+++ b/login-rebuilder.php
@@ -1406 +1406 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 		extract( $_POST );
```

### 🔵 RCE — `login-rebuilder.php:1496` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `extract`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches extract, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/login-rebuilder.php
+++ b/login-rebuilder.php
@@ -1496 +1496 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $_POST ) + allowlist
 		extract( $_POST );
```

### 🔵 HEADER_INJECTION — `login-rebuilder.php:3255` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches header, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/login-rebuilder.php
+++ b/login-rebuilder.php
@@ -3255 +3255 @@
+				// FIX: strip CR/LF and sanitize before header( $filename )
 				header( 'Content-Disposition: attachment; filename='.$filename );
```

### ⚪ LFI — `login-rebuilder.php:2197` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/login-rebuilder.php
+++ b/login-rebuilder.php
@@ -2197 +2197 @@
+			// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 			preg_replace( "/\r\n|\r|\n/", "\r", trim( @file_get_contents( $this->_login_file_path( $filename ) ) ) ) );
```

---

```
======================================
Round Summary

Target:          login-rebuilder
Version:         2.8.8
Finding:         rce via extract
Status:          inconclusive_authgated
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      extract( $_POST );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
