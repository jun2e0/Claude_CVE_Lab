# Vulnerability Scan Report — `wp-rest-cache` v2026.3.1

- Generated: 2026-07-25 13:57:33Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `48ed6ca3eb30f910ce7730f679717d5eb2785cce36433bffaf53988c1c74e42c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `admin/class-admin.php:355` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/admin/class-admin.php
+++ b/admin/class-admin.php
@@ -355 +355 @@
+// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 include_once $this->settings_panels[ $sub ]['template'];
```

---

```
======================================
Round Summary

Target:          wp-rest-cache
Version:         2026.3.1
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      include_once $this->settings_panels[ $sub ]['template'];
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
