# Vulnerability Scan Report — `designsetgo` v2.5.1

- Generated: 2026-07-25 13:57:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7aa0d3f1d75cac28c0f2ffd84a3cd701929fa72494038ff6cb754c51a9352e16`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟢 RCE — `includes/dynamic-tags/class-dynamic-tags-image-resolver.php:188` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/dynamic-tags/class-dynamic-tags-image-resolver.php
+++ b/includes/dynamic-tags/class-dynamic-tags-image-resolver.php
@@ -188 +188 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $value ) + allowlist
 $value                  = call_user_func( $binding->get_value_callback, $args, null, 'url' );
```

### 🟢 RCE — `includes/dynamic-tags/class-dynamic-tags-registry.php:260` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $args/$source)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/dynamic-tags/class-dynamic-tags-registry.php
+++ b/includes/dynamic-tags/class-dynamic-tags-registry.php
@@ -260 +260 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $binding ) + allowlist
 return call_user_func( $binding->get_value_callback, $args, null, 'content' );
```

---

```
======================================
Round Summary

Target:          designsetgo
Version:         2.5.1
Finding:         rce via call_user_func
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      $value                  = call_user_func( $binding->get_value_callback, $args, n
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
