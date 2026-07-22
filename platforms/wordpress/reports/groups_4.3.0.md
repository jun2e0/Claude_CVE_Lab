# Vulnerability Scan Report — `groups` v4.3.0

- Generated: 2026-07-22 09:44:11Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `28c8d7b76200948c3030af0fc81130cb1d52816ad79e23df99ef4493be6176af`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 4 |

## Findings (candidates / confirmed)

### 🟡 XSS — `lib/admin/groups-admin-capabilities-add.php:77` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/admin/groups-admin-capabilities-add.php
+++ b/lib/admin/groups-admin-capabilities-add.php
@@ -77 +77 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 XSS — `lib/admin/groups-admin-capabilities-edit.php:87` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/admin/groups-admin-capabilities-edit.php
+++ b/lib/admin/groups-admin-capabilities-edit.php
@@ -87 +87 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 XSS — `lib/admin/groups-admin-groups-add.php:135` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/admin/groups-admin-groups-add.php
+++ b/lib/admin/groups-admin-groups-add.php
@@ -135 +135 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

### 🟡 XSS — `lib/admin/groups-admin-groups-edit.php:177` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/admin/groups-admin-groups-edit.php
+++ b/lib/admin/groups-admin-groups-edit.php
@@ -177 +177 @@
+// FIX: esc_html( $output )   /* or esc_attr / wp_kses_post depending on context */
 echo $output; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
```

---

```
======================================
Round Summary

Target:          groups
Version:         4.3.0
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      echo $output; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
