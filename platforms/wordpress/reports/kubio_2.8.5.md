# Vulnerability Scan Report — `kubio` v2.8.5

- Generated: 2026-07-28 14:38:49Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `7517fd77c0e27b6965cdaf290ed4ada504559e4b3642117e9a6f0b3e4db9b952`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 3 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `lib/src/DemoSites/DemoSitesRepository.php:76` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/lib/src/DemoSites/DemoSitesRepository.php
+++ b/lib/src/DemoSites/DemoSitesRepository.php
@@ -76 +76 @@
+					// FIX: esc_html( $reload )   /* or esc_attr / wp_kses_post depending on context */
 					if(<?php echo ( $reload ? 'true' : 'false' ); ?>){
```

### 🟡 LFI — `lib/admin-pages/kubio-get-started.php:98` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/lib/admin-pages/kubio-get-started.php
+++ b/lib/admin-pages/kubio-get-started.php
@@ -98 +98 @@
+// FIX: use an allowlist; validate_file($tab_partial_file) and restrict to a known base dir
 require_once $tab_partial_file;
```

### 🟢 LFI — `lib/api/colibri.php:150` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/api/colibri.php
+++ b/lib/api/colibri.php
@@ -150 +150 @@
+// FIX: use an allowlist; validate_file($zip_path) and restrict to a known base dir
 'body'    => file_get_contents( $zip_path ),
```

### 🟢 LFI — `lib/api/colibri.php:213` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/api/colibri.php
+++ b/lib/api/colibri.php
@@ -213 +213 @@
+// FIX: use an allowlist; validate_file($zip_path) and restrict to a known base dir
 'body'    => file_get_contents( $zip_path ),
```

### 🟢 LFI — `lib/full-site-editing/block-templates.php:142` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [interprocedural (param $template_file/$template_type)]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/lib/full-site-editing/block-templates.php
+++ b/lib/full-site-editing/block-templates.php
@@ -142 +142 @@
+// FIX: use an allowlist; validate_file($template_content) and restrict to a known base dir
 $template_content       = file_get_contents( $template_file['path'] );
```

### 🟣 BROKEN_ACCESS_CONTROL — `lib/filters/dismissable-notice.php:95` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:kubio-dismissable-notice--dismiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax _kubio_dismiss_dismissable_notice() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          kubio
Version:         2.8.5
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      if(<?php echo ( $reload ? 'true' : 'false' ); ?>){
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
