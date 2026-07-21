# Vulnerability Scan Report — `media-cloud-sync` v1.3.11

- Generated: 2026-07-17 08:29:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b5b68e0e6aa8d3df5e26d16c3324586e448e201eca81a48f6fa301c424363ed4`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### ⚪ RCE — `includes/sdk/s3/Aws/Credentials/CredentialProvider.php:510` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep did not corroborate. Could be a real flow it can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/sdk/s3/Aws/Credentials/CredentialProvider.php
+++ b/includes/sdk/s3/Aws/Credentials/CredentialProvider.php
@@ -510 +510 @@
+                // FIX: avoid shelling out on input; if unavoidable escapeshellarg( $sourceCredentials ) + allowlist
                 $sourceCredentials = \call_user_func(CredentialProvider::ini($sourceProfileName, $filename, $config))->wait();
```

---

```
======================================
Round Summary

Target:          media-cloud-sync
Version:         1.3.11
Finding:         rce via call_user_func
Status:          needs_review
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $sourceCredentials = \call_user_func(CredentialProvider::ini($sourceProfileName,
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
