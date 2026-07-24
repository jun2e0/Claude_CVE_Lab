# Vulnerability Scan Report — `phpinfo-wp` v7.2.4

- Generated: 2026-07-24 18:29:53Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b13b16168db89b096a190910170cf912543573e5c15c4586d5a42b5edefba2e6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |

## Findings (candidates / confirmed)

### 🔵 PATH_TRAVERSAL — `views/htaccess.php:176` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/htaccess.php
+++ b/views/htaccess.php
@@ -176 +176 @@
+                // FIX: sanitize_file_name( basename( $cache_file ) ) + base-dir containment check
                 file_put_contents($cache_file, $custom_raw);
```

### 🔵 PATH_TRAVERSAL — `views/htaccess.php:203` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/views/htaccess.php
+++ b/views/htaccess.php
@@ -203 +203 @@
+            // FIX: sanitize_file_name( basename( $cache_file ) ) + base-dir containment check
             file_put_contents($cache_file, $custom_raw);
```

---

```
======================================
Round Summary

Target:          phpinfo-wp
Version:         7.2.4
Finding:         path_traversal via file_put_contents
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      file_put_contents($cache_file, $custom_raw);
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
