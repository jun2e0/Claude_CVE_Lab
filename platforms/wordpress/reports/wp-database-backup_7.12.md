# Vulnerability Scan Report — `wp-database-backup` v7.12

- Generated: 2026-07-24 00:18:40Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0152bd332ed4e8d2db0e1381f33602141c5d5087122f95749f8726c17a7dab92`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/features.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/features.php
+++ b/includes/features.php
@@ -60 +60 @@
+    // FIX: use an allowlist; validate_file($file_path) and restrict to a known base dir
     file_put_contents( $file_path, file_get_contents( $chunk_tmp ), FILE_APPEND );
```

### 🔵 PATH_TRAVERSAL — `includes/features.php:60` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_put_contents, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/features.php
+++ b/includes/features.php
@@ -60 +60 @@
+    // FIX: sanitize_file_name( basename( $file_path ) ) + base-dir containment check
     file_put_contents( $file_path, file_get_contents( $chunk_tmp ), FILE_APPEND );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/features.php:37` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdbbkp_upload_site_chunk`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax wpdbbkp_upload_site_chunk() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/filter.php:44` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpdbbkp_email_unsubscribe`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** unauth-ajax handler wpdbbkp_unsubcribe_email_notification() writes option/meta/user/post with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/admin/filter.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpdbbkp_email_unsubscribe`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax wpdbbkp_unsubcribe_email_notification() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-database-backup
Version:         7.12
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      file_put_contents( $file_path, file_get_contents( $chunk_tmp ), FILE_APPEND );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
