# Vulnerability Scan Report — `aitoel-html-importer` v1.3.45

- Generated: 2026-09-17 23:09:03Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e64ae41cda2aa50aebacfeba2eebd9b2f2959775764ac4c0b304a751087dcff6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟡 SSRF — `includes/class-converter.php:334` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-converter.php
+++ b/includes/class-converter.php
@@ -334 +334 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, array(
```

### 🟡 SSRF — `includes/class-converter.php:4295` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/class-converter.php
+++ b/includes/class-converter.php
@@ -4295 +4295 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post($api_url, array(
```

### 🔵 LFI — `includes/class-converter.php:242` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-converter.php
+++ b/includes/class-converter.php
@@ -242 +242 @@
+            // FIX: use an allowlist; validate_file($html) and restrict to a known base dir
             $html = file_get_contents($upload_tmp);
```

---

```
======================================
Round Summary

Target:          aitoel-html-importer
Version:         1.3.45
Finding:         ssrf via rt-wp-ssrf-remote
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_post($api_url, array(
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
