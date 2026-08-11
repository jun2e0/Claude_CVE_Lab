# Vulnerability Scan Report — `ubigeo-peru` v4.7

- Generated: 2026-08-11 01:56:44Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `4c7b8bcffff4fe0495f59e6cb9898fc40bad8bd1193f05afd54a87acac0a725e`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 7 |

## Findings (candidates / confirmed)

### 🟢 XSS — `rt_ubigeo_admin.php:49` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/rt_ubigeo_admin.php
+++ b/rt_ubigeo_admin.php
@@ -49 +49 @@
+// FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
 class="nav-tab<?php echo ( $current_tab === 'docs' ) ? ' nav-tab-active' : ''; ?>">
```

### 🟢 XSS — `rt_ubigeo_admin.php:56` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/rt_ubigeo_admin.php
+++ b/rt_ubigeo_admin.php
@@ -56 +56 @@
+// FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
 class="nav-tab<?php echo ( $current_tab === 'cost' ) ? ' nav-tab-active' : ''; ?>">
```

### 🟢 XSS — `rt_ubigeo_admin.php:61` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/rt_ubigeo_admin.php
+++ b/rt_ubigeo_admin.php
@@ -61 +61 @@
+// FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
 class="nav-tab<?php echo ( $current_tab === 'import' ) ? ' nav-tab-active' : ''; ?>">
```

### 🟢 XSS — `rt_ubigeo_admin.php:66` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/rt_ubigeo_admin.php
+++ b/rt_ubigeo_admin.php
@@ -66 +66 @@
+// FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
 class="nav-tab<?php echo ( $current_tab === 'license' ) ? ' nav-tab-active' : ''; ?>">
```

### 🟢 XSS — `rt_ubigeo_admin.php:73` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/rt_ubigeo_admin.php
+++ b/rt_ubigeo_admin.php
@@ -73 +73 @@
+// FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
 class="nav-tab<?php echo ( $current_tab === 'settings' ) ? ' nav-tab-active' : ''; ?>">
```

### 🟢 XSS — `rt_ubigeo_admin.php:78` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/rt_ubigeo_admin.php
+++ b/rt_ubigeo_admin.php
@@ -78 +78 @@
+// FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
 class="nav-tab<?php echo ( $current_tab === 'help' ) ? ' nav-tab-active' : ''; ?>">
```

### 🟢 XSS — `rt_ubigeo_admin.php:83` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/rt_ubigeo_admin.php
+++ b/rt_ubigeo_admin.php
@@ -83 +83 @@
+// FIX: esc_html( $current_tab )   /* or esc_attr / wp_kses_post depending on context */
 class="nav-tab<?php echo ( $current_tab === 'addons' ) ? ' nav-tab-active' : ''; ?>">
```

---

```
======================================
Round Summary

Target:          ubigeo-peru
Version:         4.7
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      class="nav-tab<?php echo ( $current_tab === 'docs' ) ? ' nav-tab-active' : ''; ?
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
