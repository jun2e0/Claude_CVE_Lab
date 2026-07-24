# Vulnerability Scan Report — `flexible-elementor-panel` v2.6.1

- Generated: 2026-07-24 05:37:21Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `40927dea32bea02154bc2456e3dca674e64e35ed338807fc03c5a6bb4fdf4b1f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 3 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/tabs/debug.php:15` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fep_get_options`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler get_row_sql() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fep-nonce-admin'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/tabs/debug.php:18` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:fep_reset_options`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler delete_row_sql() reads/renders post content or meta, writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['fep-nonce-admin'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `admin/settings/tabs/debug.php:17` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:fep_reset_options`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete_row_sql() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `admin/settings/tabs/debug.php:133` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/admin/settings/tabs/debug.php
+++ b/admin/settings/tabs/debug.php
@@ -133 +133 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 $html .= __('Note: all settings saved, will be print above. If the settings not appear, it means it is configured by default', 'flexible-editor-panel') . '<br><br>';
```

### ⚫ XSS — `admin/settings/tabs/debug.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `print`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches print

**Suggested fix (diff):**

```diff
--- a/admin/settings/tabs/debug.php
+++ b/admin/settings/tabs/debug.php
@@ -143 +143 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 $html .= __('Note: all settings saved, will be print above. If the settings not appear, it means it is configured by default', 'flexible-editor-panel') . '<br><br>';
```

### ⚫ XSS — `admin/settings/tabs/debug.php:156` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/admin/settings/tabs/debug.php
+++ b/admin/settings/tabs/debug.php
@@ -156 +156 @@
+// FIX: esc_html( $html )   /* or esc_attr / wp_kses_post depending on context */
 echo $html;
```

---

```
======================================
Round Summary

Target:          flexible-elementor-panel
Version:         2.6.1
Finding:         broken_access_control via unauth-ajax:fep_get_options
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 3
Root Cause:      fep_get_options -> get_row_sql()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
