# Vulnerability Scan Report — `xml-sitemap-generator-for-google` v2.3.5

- Generated: 2026-07-23 13:39:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `89eccd5c03d6960fc96e9f9f4b7b759e9becb99f492cdb5b69822d49f21d8705`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `includes/ImportExport.php:19` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/ImportExport.php
+++ b/includes/ImportExport.php
@@ -19 +19 @@
+			// FIX: use an allowlist; validate_file($import_data) and restrict to a known base dir
 			$import_data = file_get_contents( $_FILES['import_file']['tmp_name'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/Notices.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sgg_disable_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax disable_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          xml-sitemap-generator-for-google
Version:         2.3.5
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $import_data = file_get_contents( $_FILES['import_file']['tmp_name'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
