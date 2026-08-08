# Vulnerability Scan Report — `ocean-stick-anything` v2.1.0

- Generated: 2026-08-08 05:52:14Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e0624db94ce1ce85fd45d76796c286578be229827136931c77d81dad5884df7a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `ocean-stick-anything.php:430` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/ocean-stick-anything.php
+++ b/ocean-stick-anything.php
@@ -430 +430 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'osa_' . $key, sanitize_text_field( wp_unslash( $_POST['osa_settings'][ $key ] ) ) );
```

### 🔶 PHP_OBJECT_INJECTION — `ocean-stick-anything.php:430` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=osa_, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          ocean-stick-anything
Version:         2.1.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option( 'osa_' . $key, sanitize_text_field( wp_unslash( $_POST['osa_setti
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
