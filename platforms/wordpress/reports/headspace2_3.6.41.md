# Vulnerability Scan Report — `headspace2` v3.6.41

- Generated: 2026-08-10 05:02:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `e3d70bb1ab0c11ab8e5d6e6cc6599bc25f7e76951fae0dfab719a2624f45b4e0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟢 likely_true_positive_dataflow | 4 |
| 🔵 inconclusive_authgated | 5 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟠 OPTIONS_WRITE — `headspace.php:236` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/headspace.php
+++ b/headspace.php
@@ -236 +236 @@
+				// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 				update_option( 'headspace_cat_'.$id, $settings );
```

### 🟠 HEADER_INJECTION — `modules/site/first-time-visitor.php:54` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** auth
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches setcookie with no sanitizer/guard on the path. Dataflow: HEADER_INJECTION candidate via dataflow [multi-hop]: taint reaches setcookie

**Suggested fix (diff):**

```diff
--- a/modules/site/first-time-visitor.php
+++ b/modules/site/first-time-visitor.php
@@ -54 +54 @@
+				// FIX: strip CR/LF and sanitize before header( $visits )
 				setcookie ('hs_first_time', $visits  + 1, time () + 60 * 60 * 24 * 3, $url['path'].'/');
```

### 🟢 OPTIONS_WRITE — `ajax.php:250` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -250 +250 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'headspace_options', array_filter( $options ) );
```

### 🟢 OPTIONS_WRITE — `headspace.php:364` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/headspace.php
+++ b/headspace.php
@@ -364 +364 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'headspace_options', $options);
```

### 🟢 OPTIONS_WRITE — `models/modules.php:55` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/models/modules.php
+++ b/models/modules.php
@@ -55 +55 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option ('headspace_options', $options);
```

### 🟢 OPTIONS_WRITE — `models/site.php:51` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/models/site.php
+++ b/models/site.php
@@ -51 +51 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option ('headspace_options', $options);
```

### 🔵 OPTIONS_WRITE — `ajax.php:95` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -95 +95 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'headspace_'.$id, $settings );
```

### 🔵 LFI — `ajax.php:166` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -166 +166 @@
+					// FIX: use an allowlist; validate_file($newmod[$module->file()]) and restrict to a known base dir
 					$newmod[$module->file()] = $name;
```

### 🔵 LFI — `ajax.php:180` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -180 +180 @@
+					// FIX: use an allowlist; validate_file($newmod[$module->file()]) and restrict to a known base dir
 					$newmod[$module->file()] = $name;
```

### 🔵 XSS — `ajax.php:299` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -299 +299 @@
+			// FIX: esc_html( $excerpt )   /* or esc_attr / wp_kses_post depending on context */
 			echo $excerpt;
```

### 🔵 XXE — `ajax.php:325` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/ajax.php
+++ b/ajax.php
@@ -325 +325 @@
+			// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 			$tags->load( $settings );
```

### ⚪ XSS — `headspace.php:501` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/headspace.php
+++ b/headspace.php
@@ -501 +501 @@
+	// FIX: esc_html( $headspace )   /* or esc_attr / wp_kses_post depending on context */
 	echo $headspace->capture ('tags', array ('tags' => explode (',', $settings['keywords'])));
```

## Cross-verified false positives

### ⚫ XXE — `models/modules.php:155` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [second-order stored->read]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/models/modules.php
+++ b/models/modules.php
@@ -155 +155 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $module->load ($settings);
```

### ⚫ XXE — `models/site.php:91` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `DOMDocument_load`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XXE candidate via dataflow [second-order stored->read]: taint reaches DOMDocument_load

**Suggested fix (diff):**

```diff
--- a/models/site.php
+++ b/models/site.php
@@ -91 +91 @@
+// FIX: libxml_disable_entity_loader(true) / pass LIBXML_NONET|LIBXML_NOENT-free flags and reject DOCTYPE declarations
 $module->load ($options['site'][$name]);
```

### ⚫ OPTIONS_WRITE — `models/upgrade.php:109` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/models/upgrade.php
+++ b/models/upgrade.php
@@ -109 +109 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option ('headspace_options', $options);
```

---

```
======================================
Round Summary

Target:          headspace2
Version:         3.6.41
Finding:         options_write via update_option
Status:          likely_true_positive
Candidates:      12  FalsePositives(x-verified): 3
Root Cause:      update_option( 'headspace_cat_'.$id, $settings );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
