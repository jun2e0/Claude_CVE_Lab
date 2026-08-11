# Vulnerability Scan Report — `news-kit-elementor-addons` v1.4.7

- Generated: 2026-08-11 07:51:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a7a828a678b825773f74502bdbdc3bc9141b1c4227183aa28a271bf195b1722`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 2 |
| 🟣 authz_review | 6 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 6 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟢 LFI — `admin/admin.php:1308` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. LFI candidate via dataflow [second-order stored->read]: taint reaches include/require

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -1308 +1308 @@
+// FIX: use an allowlist; validate_file($builder_active_class) and restrict to a known base dir
 $builder_active_class = ( isset( $assigned_pages['include'] ) && ! empty( $assigned_pages['include'] ) && sizeof( $assigned_pages['include'] ) > 0 && $assigned_pages['use'] === '1' ) || ( $tab === '404-builder' && $nekit_404_active_template == $template_id );
```

### 🔵 OPTIONS_WRITE — `admin/admin.php:1810` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches update_option, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -1810 +1810 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'nekit_404_active_template', $option );
```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:85` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nekit_render_mega_menu_modal`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax render_mega_menu_modal() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:86` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nekit_update_mega_menu_option_val`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_mega_menu_option_val() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:87` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nekit_update_mega_menu_form`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_mega_menu_form() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:89` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nekit_update_templates_meta_action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax update_templates_meta_action() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:93` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nekit_404_builder_active`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax nekit_404_builder_active() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/admin.php:94` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:nekit_builder_active`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax nekit_builder_active() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/admin.php:1759` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `privilege / auth / code`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler install_importer is [ANY-LOGGED-IN? | CRITICAL] with guard=nekit-admin-nonce and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `admin/admin.php:858` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `fixed option / meta write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:ANY-LOGGED-IN?, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler render_mega_menu_modal is [ANY-LOGGED-IN? | HIGH] with guard=nekit-admin-nonce and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/admin.php:375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/admin/admin.php
+++ b/admin/admin.php
@@ -375 +375 @@
+																// FIX: esc_html( $option )   /* or esc_attr / wp_kses_post depending on context */
 																<span class="tab-label"><?php echo esc_html( $option ); ?></span>
```

---

```
======================================
Round Summary

Target:          news-kit-elementor-addons
Version:         1.4.7
Finding:         lfi via include/require
Status:          likely_true_positive_dataflow
Candidates:      10  FalsePositives(x-verified): 1
Root Cause:      $builder_active_class = ( isset( $assigned_pages['include'] ) && ! empty( $assig
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
