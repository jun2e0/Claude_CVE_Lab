# Vulnerability Scan Report — `scim-user-provisioning` v1.1.5

- Generated: 2026-08-23 04:46:13Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `31dd2164d96f1d7debaf9c10deac6f1099b32919086358e3de01ad6a34ed0ead`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ LFI — `mo-scim-user-provisioner-menu-settings.php:390` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/mo-scim-user-provisioner-menu-settings.php
+++ b/mo-scim-user-provisioner-menu-settings.php
@@ -390 +390 @@
+		// FIX: use an allowlist; validate_file($post) and restrict to a known base dir
 		$post = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          scim-user-provisioning
Version:         1.1.5
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
