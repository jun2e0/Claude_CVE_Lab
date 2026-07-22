# Vulnerability Scan Report — `seo-redirection` v9.18

- Generated: 2026-07-22 08:54:25Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a712ced5a24190303c60904ed166e8b625169e3cca0abcb5bcda8a15c1e1abed`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 3 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `seo-redirection.php:286` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:wpsr_dismiss_404_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Authenticated ajax wpsr_dismiss_404_notice() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `seo-redirection.php:881` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:customAddUpdate`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax WPSR_customAddUpdate_callback() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `seo-redirection.php:1511` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:sr_dismiss_notice`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** Authenticated ajax WPSR_dismiss_notice_callback() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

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

---

```
======================================
Round Summary

Target:          seo-redirection
Version:         9.18
Finding:         broken_access_control via authed-ajax:wpsr_dismiss_404_notice
Status:          authz_review
Candidates:      3  FalsePositives(x-verified): 2
Root Cause:      wp_ajax_wpsr_dismiss_404_notice -> wpsr_dismiss_404_notice()
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
