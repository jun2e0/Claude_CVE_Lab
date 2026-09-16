# Vulnerability Scan Report — `aarambha-demo-sites` v2.0.1

- Generated: 2026-09-16 01:48:13Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a5bb8bcc0ffaf94dfb5e4feb10393bc23c78dba2d64957ba0772fbc7eb17221`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 1 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `inc/main/classes/class-aarambha-ds-ajax.php:822` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/main/classes/class-aarambha-ds-ajax.php
+++ b/inc/main/classes/class-aarambha-ds-ajax.php
@@ -822 +822 @@
+// FIX: json_decode($key) OR unserialize($key, ['allowed_classes' => false])
 update_option(sanitize_text_field($key), maybe_unserialize($value));
```

### 🔶 PHP_OBJECT_INJECTION — `inc/main/classes/class-aarambha-ds-ajax.php:356` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REST-PARAM reaches a maybe_unserialize store (key=data, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          aarambha-demo-sites
Version:         2.0.1
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      update_option(sanitize_text_field($key), maybe_unserialize($value));
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
