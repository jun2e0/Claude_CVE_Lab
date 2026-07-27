# Vulnerability Scan Report — `debug-bar-console` v0.3.1

- Generated: 2026-07-27 00:56:55Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ae2192206c99f1491c0cb2f0d2dcfa17989faa9dfd5c0326a4118959416a5000`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 SQLI — `class-debug-bar-console.php:94` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/class-debug-bar-console.php
+++ b/class-debug-bar-console.php
@@ -94 +94 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $this )   /* never interpolate raw */
 $this->print_mysql_table( $wpdb->get_results( $query, ARRAY_A ), $query );
```

### 🔵 RCE — `class-debug-bar-console.php:87` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `eval`  |  **Severity hint:** critical  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-rce-exec`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 engines agree input reaches eval, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/class-debug-bar-console.php
+++ b/class-debug-bar-console.php
@@ -87 +87 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $data ) + allowlist
 			eval( $data );
```

## Cross-verified false positives

### ⚫ XSS — `class-debug-bar-console.php:22` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/class-debug-bar-console.php
+++ b/class-debug-bar-console.php
@@ -22 +22 @@
+		// FIX: esc_html( $mode )   /* or esc_attr / wp_kses_post depending on context */
 		<form id="debug-bar-console" class="debug-bar-console-mode-<?php echo esc_attr( $mode ); ?>">
```

---

```
======================================
Round Summary

Target:          debug-bar-console
Version:         0.3.1
Finding:         sqli via rt-wp-sqli-wpdb
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      $this->print_mysql_table( $wpdb->get_results( $query, ARRAY_A ), $query );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
