# Vulnerability Scan Report — `wp-recipe-maker` v10.7.1

- Generated: 2026-07-23 03:25:16Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `715ccb6a39a0b2a97d5ed7241d601d4d5321972d62564a30903a6fd4a063af14`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 14 |
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-cookbook.php:142` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-cookbook.php
+++ b/includes/admin/import/class-wprm-import-cookbook.php
@@ -142 +142 @@
+// FIX: json_decode($prep_time) OR unserialize($prep_time, ['allowed_classes' => false])
 $prep_time = isset( $post_meta['cookbook_prep_time'] ) ? maybe_unserialize( $post_meta['cookbook_prep_time'][0] ) : array( 'hours' => 0, 'minutes' => 0, 'seconds' => 0 );
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-cookbook.php:148` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-cookbook.php
+++ b/includes/admin/import/class-wprm-import-cookbook.php
@@ -148 +148 @@
+// FIX: json_decode($inactive_time) OR unserialize($inactive_time, ['allowed_classes' => false])
 $inactive_time = isset( $post_meta['cookbook_inactive_time'] ) ? maybe_unserialize( $post_meta['cookbook_inactive_time'][0] ) : array( 'hours' => 0, 'minutes' => 0, 'seconds' => 0 );
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-cookbook.php:156` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-cookbook.php
+++ b/includes/admin/import/class-wprm-import-cookbook.php
@@ -156 +156 @@
+// FIX: json_decode($total_time) OR unserialize($total_time, ['allowed_classes' => false])
 $total_time = isset( $post_meta['cookbook_total_time'] ) ? maybe_unserialize( $post_meta['cookbook_total_time'][0] ) : array( 'hours' => 0, 'minutes' => 0, 'seconds' => 0 );
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-cookbook.php:176` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-cookbook.php
+++ b/includes/admin/import/class-wprm-import-cookbook.php
@@ -176 +176 @@
+// FIX: json_decode($cookbook_ingredients) OR unserialize($cookbook_ingredients, ['allowed_classes' => false])
 $cookbook_ingredients = isset( $post_meta['cookbook_ingredients'] ) ? maybe_unserialize( $post_meta['cookbook_ingredients'][0] ) : array( 'raw' => '', 'parsed' => array() );
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-cookbook.php:202` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-cookbook.php
+++ b/includes/admin/import/class-wprm-import-cookbook.php
@@ -202 +202 @@
+// FIX: json_decode($cookbook_instructions) OR unserialize($cookbook_instructions, ['allowed_classes' => false])
 $cookbook_instructions = isset( $post_meta['cookbook_instructions'] ) ? maybe_unserialize( $post_meta['cookbook_instructions'][0] ) : array( 'raw' => '', 'parsed' => array() );
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-cookbook.php:258` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-cookbook.php
+++ b/includes/admin/import/class-wprm-import-cookbook.php
@@ -258 +258 @@
+// FIX: json_decode($cookbook_nutrition) OR unserialize($cookbook_nutrition, ['allowed_classes' => false])
 $cookbook_nutrition = isset( $post_meta['cookbook_nutrition'] ) ? maybe_unserialize( $post_meta['cookbook_nutrition'][0] ) : array();
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-foodiepress.php:149` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-foodiepress.php
+++ b/includes/admin/import/class-wprm-import-foodiepress.php
@@ -149 +149 @@
+// FIX: json_decode($foodiepress_recipe_options) OR unserialize($foodiepress_recipe_options, ['allowed_classes' => false])
 $foodiepress_recipe_options = maybe_unserialize( $post_meta['cookingpressrecipeoptions'][0] );
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-foodiepress.php:170` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-foodiepress.php
+++ b/includes/admin/import/class-wprm-import-foodiepress.php
@@ -170 +170 @@
+// FIX: json_decode($ingredients) OR unserialize($ingredients, ['allowed_classes' => false])
 $ingredients = maybe_unserialize( $post_meta['cookingpressingridients'][0] );
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-foodiepress.php:240` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-foodiepress.php
+++ b/includes/admin/import/class-wprm-import-foodiepress.php
@@ -240 +240 @@
+// FIX: json_decode($nutrition) OR unserialize($nutrition, ['allowed_classes' => false])
 $nutrition = maybe_unserialize( $post_meta['cookingpressntfacts'][0] );
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-simplerecipepro.php:204` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-simplerecipepro.php
+++ b/includes/admin/import/class-wprm-import-simplerecipepro.php
@@ -204 +204 @@
+// FIX: json_decode($ingredients) OR unserialize($ingredients, ['allowed_classes' => false])
 $ingredients = maybe_unserialize( $post_meta['_simple_recipe_pro_ingredients'][0] );
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-wpdelicious.php:165` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-wpdelicious.php
+++ b/includes/admin/import/class-wprm-import-wpdelicious.php
@@ -165 +165 @@
+// FIX: json_decode($delicious_recipe) OR unserialize($delicious_recipe, ['allowed_classes' => false])
 $delicious_recipe = maybe_unserialize( $post_meta['delicious_recipes_metadata'][0] );
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-wpultimaterecipe.php:223` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-wpultimaterecipe.php
+++ b/includes/admin/import/class-wprm-import-wpultimaterecipe.php
@@ -223 +223 @@
+// FIX: json_decode($ingredients) OR unserialize($ingredients, ['allowed_classes' => false])
 $ingredients = isset( $post_meta['recipe_ingredients'] ) ? maybe_unserialize( $post_meta['recipe_ingredients'][0] ) : array();
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-wpultimaterecipe.php:249` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-wpultimaterecipe.php
+++ b/includes/admin/import/class-wprm-import-wpultimaterecipe.php
@@ -249 +249 @@
+// FIX: json_decode($instructions) OR unserialize($instructions, ['allowed_classes' => false])
 $instructions = isset( $post_meta['recipe_instructions'] ) ? maybe_unserialize( $post_meta['recipe_instructions'][0] ) : array();
```

### 🟢 DESERIALIZE — `includes/admin/import/class-wprm-import-wpultimaterecipe.php:303` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `maybe_unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [interprocedural (param $id)]: taint reaches maybe_unserialize

**Suggested fix (diff):**

```diff
--- a/includes/admin/import/class-wprm-import-wpultimaterecipe.php
+++ b/includes/admin/import/class-wprm-import-wpultimaterecipe.php
@@ -303 +303 @@
+// FIX: json_decode($nutrition) OR unserialize($nutrition, ['allowed_classes' => false])
 $nutrition = isset( $post_meta['recipe_nutritional'] ) ? maybe_unserialize( $post_meta['recipe_nutritional'][0] ) : array();
```

### 🔵 LFI — `includes/admin/tools/class-wprm-tools-settings-transfer.php:107` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/class-wprm-tools-settings-transfer.php
+++ b/includes/admin/tools/class-wprm-tools-settings-transfer.php
@@ -107 +107 @@
+		// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 		$file_contents = file_get_contents( $_FILES['wprm_settings_file']['tmp_name'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

### 🔵 LFI — `includes/admin/tools/class-wprm-tools-templates-transfer.php:94` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/tools/class-wprm-tools-templates-transfer.php
+++ b/includes/admin/tools/class-wprm-tools-templates-transfer.php
@@ -94 +94 @@
+		// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 		$file_contents = file_get_contents( $_FILES['wprm_templates_file']['tmp_name'] ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
```

## Cross-verified false positives

### ⚫ LFI — `includes/public/class-wprm-blocks.php:422` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/public/class-wprm-blocks.php
+++ b/includes/public/class-wprm-blocks.php
@@ -422 +422 @@
+					// FIX: use an allowlist; validate_file($json_input) and restrict to a known base dir
 					$json_input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/public/class-wprm-list-shortcode.php:181` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/public/class-wprm-list-shortcode.php
+++ b/includes/public/class-wprm-list-shortcode.php
@@ -181 +181 @@
+				// FIX: use an allowlist; validate_file($json_input) and restrict to a known base dir
 				$json_input = file_get_contents( 'php://input' );
```

### ⚫ LFI — `includes/public/shortcodes/recipe/class-wprm-sc-counter.php:183` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:literal_read] file op reads php://input (request body) or a literal path, not a user-controlled file. 2 independent engines (custom, custom-df) agree tainted input reaches file_get_contents with no sanitizer/guard on the path. Dataflow: LFI candidate via dataflow [multi-hop]: taint reaches file_get_contents

**Suggested fix (diff):**

```diff
--- a/includes/public/shortcodes/recipe/class-wprm-sc-counter.php
+++ b/includes/public/shortcodes/recipe/class-wprm-sc-counter.php
@@ -183 +183 @@
+				// FIX: use an allowlist; validate_file($json_input) and restrict to a known base dir
 				$json_input = file_get_contents( 'php://input' );
```

---

```
======================================
Round Summary

Target:          wp-recipe-maker
Version:         10.7.1
Finding:         deserialize via maybe_unserialize
Status:          likely_true_positive_dataflow
Candidates:      16  FalsePositives(x-verified): 3
Root Cause:      $prep_time = isset( $post_meta['cookbook_prep_time'] ) ? maybe_unserialize( $pos
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
