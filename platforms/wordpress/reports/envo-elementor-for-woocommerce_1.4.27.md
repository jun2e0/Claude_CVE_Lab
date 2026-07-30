# Vulnerability Scan Report — `envo-elementor-for-woocommerce` v1.4.27

- Generated: 2026-07-29 23:59:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `57123c329242e854caeb935d6e8daf746f7d89cadb240348848a4938211e4064`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟡 LFI — `includes/admin/include/template-library.php:175` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/include/template-library.php
+++ b/includes/admin/include/template-library.php
@@ -175 +175 @@
+// FIX: use an allowlist; validate_file($fileContent) and restrict to a known base dir
 $fileContent = file_get_contents( $templateurl );
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/base.php:95` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:etww_pro_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax ajax_dismiss() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/helpers.php:347` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:etww_ajax_search`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler etww_ajax_search() reads/renders post content or meta with NO authorization guard (no capability/ownership/login/nonce). Broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          envo-elementor-for-woocommerce
Version:         1.4.27
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      $fileContent = file_get_contents( $templateurl );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
