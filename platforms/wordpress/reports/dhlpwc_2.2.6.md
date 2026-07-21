# Vulnerability Scan Report — `dhlpwc` v2.2.6

- Generated: 2026-07-20 14:59:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b7611b73891afcba567c265efac3c376314f712c3fead8ae460a8325e9e08ad1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 3 |
| 🟢 likely_true_positive_dataflow | 2 |
| 🟣 authz_review | 3 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/controller/admin/class-dhlpwc-controller-admin-order.php:439` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/includes/controller/admin/class-dhlpwc-controller-admin-order.php
+++ b/includes/controller/admin/class-dhlpwc-controller-admin-order.php
@@ -439 +439 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile($path);
```

### 🟠 LFI — `includes/controller/admin/class-dhlpwc-controller-admin-order.php:473` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `readfile`  |  **Severity hint:** high  |  **Engines:** custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** 2 independent engines (custom-df, semgrep) agree tainted input reaches readfile with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches readfile

**Suggested fix (diff):**

```diff
--- a/includes/controller/admin/class-dhlpwc-controller-admin-order.php
+++ b/includes/controller/admin/class-dhlpwc-controller-admin-order.php
@@ -473 +473 @@
+// FIX: use an allowlist; validate_file($path) and restrict to a known base dir
 readfile($path);
```

### 🟠 XSS — `includes/controller/admin/class-dhlpwc-controller-admin-order.php:539` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches print with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/includes/controller/admin/class-dhlpwc-controller-admin-order.php
+++ b/includes/controller/admin/class-dhlpwc-controller-admin-order.php
@@ -539 +539 @@
+                    // FIX: esc_html( $messages[] )   /* or esc_attr / wp_kses_post depending on context */
                     $messages[] = sprintf(_n('Failed to print label.', 'Failed to print labels.', number_format_i18n($labels), 'dhlpwc'), number_format_i18n($labels));
```

### 🟢 HEADER_INJECTION — `includes/controller/admin/class-dhlpwc-controller-admin-order.php:436` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/controller/admin/class-dhlpwc-controller-admin-order.php
+++ b/includes/controller/admin/class-dhlpwc-controller-admin-order.php
@@ -436 +436 @@
+// FIX: strip CR/LF and sanitize before header( $file )
 header('Content-Disposition: attachment; filename="'.end($file).'"');
```

### 🟢 HEADER_INJECTION — `includes/controller/admin/class-dhlpwc-controller-admin-order.php:470` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `header`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches header

**Suggested fix (diff):**

```diff
--- a/includes/controller/admin/class-dhlpwc-controller-admin-order.php
+++ b/includes/controller/admin/class-dhlpwc-controller-admin-order.php
@@ -470 +470 @@
+// FIX: strip CR/LF and sanitize before header( $file )
 header('Content-Disposition: attachment; filename="'.end($file).'"');
```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/controller/admin/class-dhlpwc-controller-admin-migrate.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dhlpwc_dismiss_migrate_notice_forever`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_notice_forever() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/controller/admin/class-dhlpwc-controller-admin-settings.php:43` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dhlpwc_dismiss_admin_notice_forever`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax dismiss_admin_notice_forever() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `includes/controller/isolated/class-dhlpwc-controller-isolated-load-switcher.php:23` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:dhlpwc_load_switcher`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax load_switcher() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          dhlpwc
Version:         2.2.6
Finding:         lfi via readfile
Status:          likely_true_positive
Candidates:      8  FalsePositives(x-verified): 0
Root Cause:      readfile($path);
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
