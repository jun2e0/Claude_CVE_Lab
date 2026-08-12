# Vulnerability Scan Report — `seo-redirection` v9.19

- Generated: 2026-08-12 05:25:08Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `dcfed7cee05485a19c3a5decaa02521b365e63b1d3e44dff7f63c09a7f5e8fec`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 3 |
| 🟣 authz_review | 2 |
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 3 |

> Knowledge base has 5 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `seo-redirection.php:286` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsr_dismiss_404_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax wpsr_dismiss_404_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `seo-redirection.php:1522` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sr_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax WPSR_dismiss_notice_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 FILE_UPLOAD — `options/option_export_import.php:1` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `BLACKLIST-UPLOAD`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: BLACKLIST-UPLOAD in @file:options\option_export_import.php (reach=?) - denies ? | misses: phar,phtml,pht,phtm,htaccess,user.ini,shtml,inc,php,php5

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `seo-redirection.php:280` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler wpsr_dismiss_404_notice is [NO-GUARD | HIGH] with guard=wp_ajax_wpsr_dismiss_404_notice and no capability check

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `seo-redirection.php:1523` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `content / user write`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:HIGH
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler WPSR_dismiss_notice_callback is [NO-GUARD | HIGH] with guard=wp_ajax_sr_dismiss_notice and no capability check

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `options/option_page_404.php:84` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options/option_page_404.php
+++ b/options/option_page_404.php
@@ -84 +84 @@
+			// FIX: esc_html( $WPSRnonce )   /* or esc_attr / wp_kses_post depending on context */
 			window.location = goto_url + "&do_404_del=" + document.getElementById('del_404_option').value+"&_wpnonce=<?php echo sprintf('%s', esc_js($WPSRnonce)); ?>";
```

### ⚫ XSS — `options/option_page_history.php:61` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/options/option_page_history.php
+++ b/options/option_page_history.php
@@ -61 +61 @@
+			// FIX: esc_html( $rlink )   /* or esc_attr / wp_kses_post depending on context */
 			<td width="150"><a href="<?php echo esc_url($rlink) ?>&del=all&_wpnonce=<?php echo $WPSRnonce;?>" class="button btn-custom btn-delete"><span style="padding-top: 3px;" class="dashicons dashicons-trash"></span>&nbsp;<?php _e("Clear History", "seo-redirection"); ?></a></td>
```

### ⚫ SQL_INJECTION — `seo-redirection.php:908` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `$wpdb->query`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** cap:CAP
- **Axis:** `axes/sqli`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). axis sqli: $redirect_from reaches an unprepared query from UNSLASHED-REQUEST in UNQUOTED context - wp_magic_quotes does not cover this shape

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          seo-redirection
Version:         9.19
Finding:         broken_access_control via authed-ajax:wpsr_dismiss_404_notice
Status:          authz_review
Candidates:      5  FalsePositives(x-verified): 3
Root Cause:      wp_ajax_wpsr_dismiss_404_notice -> wpsr_dismiss_404_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
