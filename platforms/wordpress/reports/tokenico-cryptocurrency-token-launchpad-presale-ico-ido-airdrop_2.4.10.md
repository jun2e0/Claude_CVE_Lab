# Vulnerability Scan Report — `tokenico-cryptocurrency-token-launchpad-presale-ico-ido-airdrop` v2.4.10

- Generated: 2026-07-30 00:39:56Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1288d1eae339bf977420a27696df2a388a405cb42f8c867e3c9b755456a56933`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `app/PluginHero/Http/Request.php:212` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/PluginHero/Http/Request.php
+++ b/app/PluginHero/Http/Request.php
@@ -212 +212 @@
+        // FIX: use an allowlist; validate_file($input) and restrict to a known base dir
         return file_get_contents('php://input');
```

---

```
======================================
Round Summary

Target:          tokenico-cryptocurrency-token-launchpad-presale-ico-ido-airdrop
Version:         2.4.10
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
