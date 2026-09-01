# Vulnerability Scan Report — `astra-sites` v4.7.5

- Generated: 2026-09-01 06:04:59Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `3decf4ada7105489e2b16402032d41b303ddc0fc34431600d0a4410e7e8a785c`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔶 axis_review | 18 |
| 🟢 likely_true_positive_dataflow | 5 |

> Knowledge base has 3 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `inc/lib/ai-builder/inc/traits/helper.php:291` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/inc/lib/ai-builder/inc/traits/helper.php
+++ b/inc/lib/ai-builder/inc/traits/helper.php
@@ -291 +291 @@
+// FIX: json_decode($plugins) OR unserialize($plugins, ['allowed_classes' => false])
 $plugins          = unserialize( $imported_demo_data['post-meta']['astra-blocks-required-plugins'] ); // @phpstan-ignore-line
```

### 🟢 RCE — `admin/bsf-analytics/class-bsf-analytics-events.php:232` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. RCE candidate via dataflow [interprocedural (param $value)]: taint reaches call_user_func

**Suggested fix (diff):**

```diff
--- a/admin/bsf-analytics/class-bsf-analytics-events.php
+++ b/admin/bsf-analytics/class-bsf-analytics-events.php
@@ -232 +232 @@
+// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 call_user_func( $this->option_resolver['update'], $key, $value );
```

### 🟢 OPTIONS_WRITE — `admin/bsf-analytics/class-bsf-analytics-events.php:235` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [interprocedural (param $value)]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/admin/bsf-analytics/class-bsf-analytics-events.php
+++ b/admin/bsf-analytics/class-bsf-analytics-events.php
@@ -235 +235 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( $this->slug . '_' . $key, $value );
```

### 🟢 OPTIONS_WRITE — `inc/lib/gutenberg-templates/inc/api/favorite.php:174` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/lib/gutenberg-templates/inc/api/favorite.php
+++ b/inc/lib/gutenberg-templates/inc/api/favorite.php
@@ -174 +174 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $update_status = update_option( 'ast_block_templates_favorites', $favorites );
```

### 🟢 OPTIONS_WRITE — `inc/lib/gutenberg-templates/inc/api/settings.php:162` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/lib/gutenberg-templates/inc/api/settings.php
+++ b/inc/lib/gutenberg-templates/inc/api/settings.php
@@ -162 +162 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 $status = update_option( 'ast_block_templates_ai_settings', $settings );
```

### 🟢 OPTIONS_WRITE — `inc/lib/gutenberg-templates/inc/importer/plugin.php:239` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/inc/lib/gutenberg-templates/inc/importer/plugin.php
+++ b/inc/lib/gutenberg-templates/inc/importer/plugin.php
@@ -239 +239 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option( 'ast_block_templates_ai_settings', $ast_ai_settings );
```

### 🔶 PHP_OBJECT_INJECTION — `inc/classes/class-astra-sites.php:1608` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=allowed_classes, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `inc/classes/class-astra-sites.php:1658` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `READ-REQUEST`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: READ-REQUEST from - reaches a maybe_unserialize store (key=allowed_classes, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/ai-builder/inc/classes/zipwp/class-ai-builder-zipwp-api.php:700` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler set_step_data is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/ai-builder/inc/classes/zipwp/class-ai-builder-zipwp-api.php:868` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler create_site is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/ai-builder/inc/classes/zipwp/class-ai-builder-zipwp-api.php:961` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler prepare_xml is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/ai-builder/inc/classes/zipwp/class-ai-builder-zipwp-api.php:1069` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_demo is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/ai-builder/inc/classes/zipwp/class-ai-builder-zipwp-api.php:1571` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_templates is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/ai-builder/inc/classes/zipwp/class-ai-builder-zipwp-api.php:1670` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_all_templates is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/getting-started/classes/class-gs-api.php:155` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get_action_items_content is [PUBLIC | CRITICAL+SENSITIVE] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/getting-started/classes/class-gs-api.php:246` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL+SENSITIVE
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler update_action_item_steps is [PUBLIC | CRITICAL+SENSITIVE] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/gutenberg-templates/inc/api/category.php:89` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler get is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/gutenberg-templates/inc/api/favorite.php:132` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler save is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/gutenberg-templates/inc/api/revoke-access.php:92` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler set is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/nps-survey/classes/nps-survey-script.php:363` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler submit_rating is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/nps-survey/classes/nps-survey-script.php:483` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_nps_survey_panel is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/onboarding/classes/class-astra-sites-zipwp-api.php:233` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:PUBLIC, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler revoke_access is [PUBLIC | CRITICAL] with guard=wp_rest and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/lib/ai-builder/inc/compatibility/woocommerce-payments/ai-builder-compatibility-woocommerce-payments.php:172` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler dismiss_woopayments_notice is [ANY-LOGGED-IN? | CRITICAL] with guard=woopayments_nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `inc/classes/class-astra-sites-importer.php:230` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `file write / delete`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler plugin_install_clear_directory is [ANY-LOGGED-IN? | HIGH] with guard=astra-sites and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          astra-sites
Version:         4.7.5
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      24  FalsePositives(x-verified): 0
Root Cause:      $plugins          = unserialize( $imported_demo_data['post-meta']['astra-blocks-
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
