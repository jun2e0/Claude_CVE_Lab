# Vulnerability Scan Report — `astra-sites` v4.7.1

- Generated: 2026-07-17 02:37:10Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `8a8a78db54f5bcdad78808fa1937778dd4610804ac7d6c810840fcdef2efb262`
- Engines: engine1=custom-taint (main), engine2=semgrep (cross-check)

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `inc/lib/ai-builder/inc/traits/helper.php:291` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/lib/ai-builder/inc/traits/helper.php
+++ b/inc/lib/ai-builder/inc/traits/helper.php
@@ -291 +291 @@
+// FIX: json_decode($plugins) OR unserialize($plugins, ['allowed_classes' => false])
 $plugins          = unserialize( $imported_demo_data['post-meta']['astra-blocks-required-plugins'] ); // @phpstan-ignore-line
```

---

```
======================================
Round Summary

Target:          astra-sites
Version:         4.7.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      1  FalsePositives(x-verified): 0
Root Cause:      $plugins          = unserialize( $imported_demo_data['post-meta']['astra-blocks-
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
