# Vulnerability Scan Report — `ip2location-country-blocker` v2.42.2

- Generated: 2026-07-27 09:40:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `6723982326e57f0e4d847570bb45e84d0e999fc885cf95135cd74a276c98a567`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🔵 LFI — `ip2location-country-blocker.php:2828` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ip2location-country-blocker.php
+++ b/ip2location-country-blocker.php
@@ -2828 +2828 @@
+		// FIX: use an allowlist; validate_file($rows) and restrict to a known base dir
 		$rows = json_decode(file_get_contents($_FILES['restore_file']['tmp_name']));
```

---

```
======================================
Round Summary

Target:          ip2location-country-blocker
Version:         2.42.2
Finding:         lfi via file_get_contents
Status:          inconclusive_authgated
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $rows = json_decode(file_get_contents($_FILES['restore_file']['tmp_name']));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
