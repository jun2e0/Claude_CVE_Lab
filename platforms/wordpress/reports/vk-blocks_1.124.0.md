# Vulnerability Scan Report — `vk-blocks` v1.124.0

- Generated: 2026-07-31 12:59:22Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `169f7636af6b4991e125d979ab91e8603258c9e15bc57c4a643f791fac78a492`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 3 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `inc/vk-blocks/App/RestAPI/BlockMeta/class-vk-blocks-entrypoint.php:92` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/vk-blocks/App/RestAPI/BlockMeta/class-vk-blocks-entrypoint.php
+++ b/inc/vk-blocks/App/RestAPI/BlockMeta/class-vk-blocks-entrypoint.php
@@ -92 +92 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'vk_blocks_options', $json_params['vkBlocksOption'] );
```

### 🟠 OPTIONS_WRITE — `inc/vk-blocks/font-awesome/class-vk-blocks-font-awesome-api.php:77` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/vk-blocks/font-awesome/class-vk-blocks-font-awesome-api.php
+++ b/inc/vk-blocks/font-awesome/class-vk-blocks-font-awesome-api.php
@@ -77 +77 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'vk_font_awesome_options', $options );
```

### 🟢 OPTIONS_WRITE — `inc/vk-blocks/class-vk-blocks-options.php:132` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/vk-blocks/class-vk-blocks-options.php
+++ b/inc/vk-blocks/class-vk-blocks-options.php
@@ -132 +132 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'vk_blocks_options', $options );
```

### 🟢 OPTIONS_WRITE — `inc/vk-blocks/class-vk-blocks-options.php:141` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/vk-blocks/class-vk-blocks-options.php
+++ b/inc/vk-blocks/class-vk-blocks-options.php
@@ -141 +141 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'vk_blocks_options', $options );
```

### 🟢 OPTIONS_WRITE — `inc/vk-blocks/load-bootstrap.php:66` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/vk-blocks/load-bootstrap.php
+++ b/inc/vk-blocks/load-bootstrap.php
@@ -66 +66 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'vk_blocks_options', $options );
```

---

```
======================================
Round Summary

Target:          vk-blocks
Version:         1.124.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      update_option( 'vk_blocks_options', $json_params['vkBlocksOption'] );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
