# Vulnerability Scan Report — `cloudflare` v4.14.4

- Generated: 2026-07-31 02:12:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cd0db48347ed48c86f102cc35e9cb02d6d00423a48ebb094d4af9673d01f8859`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

> Knowledge base has 1 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `src/WordPress/Hooks.php:424` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/src/WordPress/Hooks.php
+++ b/src/WordPress/Hooks.php
@@ -424 +424 @@
+            // FIX: use an allowlist; validate_file($GLOBALS[self::CLOUDFLARE_JSON]) and restrict to a known base dir
             $GLOBALS[self::CLOUDFLARE_JSON] = file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          cloudflare
Version:         4.14.4
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
