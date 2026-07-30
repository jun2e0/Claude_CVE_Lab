# Vulnerability Scan Report — `fluent-crm` v3.1.10

- Generated: 2026-07-30 08:35:20Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `d38ccfaf9f59cc8b40f964c4b706de1c779347f305b7ade32943681f9aec99b2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 2 |

> Knowledge base has 2 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ LFI — `app/Hooks/Handlers/ExternalPages.php:95` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/ExternalPages.php
+++ b/app/Hooks/Handlers/ExternalPages.php
@@ -95 +95 @@
+        // FIX: use an allowlist; validate_file($postdata) and restrict to a known base dir
         $postdata = \file_get_contents('php://input');
```

### ⚫ HEADER_INJECTION — `app/Hooks/Handlers/ExternalPages.php:795` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/app/Hooks/Handlers/ExternalPages.php
+++ b/app/Hooks/Handlers/ExternalPages.php
@@ -795 +795 @@
+                // FIX: strip CR/LF and sanitize before header( $secureHash )
                 setcookie("fc_hash_secure", $secureHash, time() + 7776000, COOKIEPATH, COOKIE_DOMAIN, is_ssl(), true);  /* expire in 90 days */
```

---

```
======================================
Round Summary

Target:          fluent-crm
Version:         3.1.10
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 2
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
