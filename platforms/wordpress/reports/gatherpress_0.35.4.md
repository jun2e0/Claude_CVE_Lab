# Vulnerability Scan Report — `gatherpress` v0.35.4

- Generated: 2026-09-17 12:37:43Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2b728a018e96294ff7ae47bcb5d385b583e9aa501b169cd3f74f850e93780deb`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 2 |

## Findings (candidates / confirmed)

### 🟠 LFI — `includes/core/classes/blocks/class-event-query.php:376` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/core/classes/blocks/class-event-query.php
+++ b/includes/core/classes/blocks/class-event-query.php
@@ -376 +376 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		$include = $request->get_param( 'include' );
```

### 🟠 LFI — `includes/core/classes/blocks/class-event-query.php:377` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches include/require with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/includes/core/classes/blocks/class-event-query.php
+++ b/includes/core/classes/blocks/class-event-query.php
@@ -377 +377 @@
+		// FIX: use an allowlist; validate_file($include) and restrict to a known base dir
 		if ( ! empty( $include ) ) {
```

### 🟢 OPTIONS_WRITE — `includes/core/classes/settings/class-network.php:403` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/includes/core/classes/settings/class-network.php
+++ b/includes/core/classes/settings/class-network.php
@@ -403 +403 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( self::OPTION_NAME, $this->sanitize( $raw ) );
```

### 🟢 OPTIONS_WRITE — `includes/core/classes/settings/class-network.php:455` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_site_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_site_option

**Suggested fix (diff):**

```diff
--- a/includes/core/classes/settings/class-network.php
+++ b/includes/core/classes/settings/class-network.php
@@ -455 +455 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_site_option( Settings::OPTION_NAME, $sanitized );
```

---

```
======================================
Round Summary

Target:          gatherpress
Version:         0.35.4
Finding:         lfi via include/require
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $include = $request->get_param( 'include' );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
