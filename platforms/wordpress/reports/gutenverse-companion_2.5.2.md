# Vulnerability Scan Report — `gutenverse-companion` v2.5.2

- Generated: 2026-07-29 04:02:12Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `034085b96d25c3514f5a969a520d4c6b1746add22b45d32bfbaafb5c27e8e934`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟢 PATH_TRAVERSAL — `includes/class-helper.php:686` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unlink`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PATH_TRAVERSAL candidate via dataflow [multi-hop]: taint reaches unlink

**Suggested fix (diff):**

```diff
--- a/includes/class-helper.php
+++ b/includes/class-helper.php
@@ -686 +686 @@
+// FIX: sanitize_file_name( basename( $temp_file ) ) + base-dir containment check
 unlink( $temp_file );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-init.php:220` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gutenverse_companion_notice_close`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax companion_notice_close() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/class-init.php:221` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:gutenverse_unibiz_dismiss_promotion_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax unibiz_promotion_close() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          gutenverse-companion
Version:         2.5.2
Finding:         path_traversal via unlink
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      unlink( $temp_file );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
