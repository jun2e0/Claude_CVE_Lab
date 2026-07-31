# Vulnerability Scan Report — `generateblocks` v2.4.0

- Generated: 2026-07-31 01:54:45Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `30d93297c73fa0130831181d2aa210ba2385eefd61af03f4aa691d6cbdf23ccd`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 1 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `includes/class-rest.php:181` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-rest.php
+++ b/includes/class-rest.php
@@ -181 +181 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( $name, $value );
```

### 🟠 OPTIONS_WRITE — `includes/class-rest.php:219` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-rest.php
+++ b/includes/class-rest.php
@@ -219 +219 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'generateblocks', array_merge( $current_settings, $new_settings ) );
```

### 🟢 OPTIONS_WRITE — `includes/class-plugin-update.php:70` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/includes/class-plugin-update.php
+++ b/includes/class-plugin-update.php
@@ -70 +70 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'generateblocks', $settings );
```

## Cross-verified false positives

### ⚫ RCE — `includes/class-meta-handler.php:448` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $id/$key)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/includes/class-meta-handler.php
+++ b/includes/class-meta-handler.php
@@ -448 +448 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $meta ) + allowlist
 $meta = $pre_value ? $pre_value : call_user_func( $callable, $id, $parent_name, true );
```

### ⚫ RCE — `includes/class-save-gate.php:495` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/class-save-gate.php
+++ b/includes/class-save-gate.php
@@ -495 +495 @@
+		// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $rule['applies'] ) + allowlist
 		return (bool) call_user_func( $rule['applies'], $content, $context );
```

### ⚫ RCE — `includes/class-save-gate.php:442` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/includes/class-save-gate.php
+++ b/includes/class-save-gate.php
@@ -442 +442 @@
+			// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $rule['exempt'] ) + allowlist
 			if ( isset( $rule['exempt'] ) && call_user_func( $rule['exempt'], $content, $context ) ) {
```

---

```
======================================
Round Summary

Target:          generateblocks
Version:         2.4.0
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      update_option( $name, $value );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
