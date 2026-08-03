# Vulnerability Scan Report — `ads-txt-by-magicbid` v2.2.4

- Generated: 2026-08-03 10:16:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `f51bef89240997b5b3564a886fe39ba29bd31c31dfc59df5bececf5132ad1216`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🔵 PATH_TRAVERSAL — `functions/functions.php:54` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/functions.php
+++ b/functions/functions.php
@@ -54 +54 @@
+    // FIX: sanitize_file_name( basename( $type ) ) + base-dir containment check
     file_put_contents(MB_PLGN_HOME_PATH . $type, '');
```

### 🔵 LFI — `functions/functions.php:126` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/functions.php
+++ b/functions/functions.php
@@ -126 +126 @@
+    // FIX: use an allowlist; validate_file($current) and restrict to a known base dir
     $current = file_get_contents(MB_PLGN_HOME_PATH . $type);
```

## Cross-verified false positives

### ⚫ PATH_TRAVERSAL — `functions/functions.php:135` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/functions/functions.php
+++ b/functions/functions.php
@@ -135 +135 @@
+    // FIX: sanitize_file_name( basename( $type ) ) + base-dir containment check
     file_put_contents(MB_PLGN_HOME_PATH . $type, $row->content);
```

---

```
======================================
Round Summary

Target:          ads-txt-by-magicbid
Version:         2.2.4
Finding:         path_traversal via file_put_contents
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      file_put_contents(MB_PLGN_HOME_PATH . $type, '');
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
