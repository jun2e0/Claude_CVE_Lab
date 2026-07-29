# Vulnerability Scan Report — `wp-stats-manager` v8.6

- Generated: 2026-07-29 07:25:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `43d84af3eca629cfe6803a3ea8411ad5c02515ce3304e4c7b824714804a3ff17`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🔵 XSS — `includes/wsm_admin_interface.php:256` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wsm_admin_interface.php
+++ b/includes/wsm_admin_interface.php
@@ -256 +256 @@
+        // FIX: esc_html( $_REQUEST['subPage'] )   /* or esc_attr / wp_kses_post depending on context */
         echo  do_shortcode("[" . WSM_PREFIX . "_showTopReferrerList searchengine='" . (isset($_REQUEST['subPage']) && $_REQUEST['subPage'] == 'SearchEngines' ? 1 : '') . "' ]");
```

### 🔵 XSS — `includes/wsm_admin_interface.php:404` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/wsm_admin_interface.php
+++ b/includes/wsm_admin_interface.php
@@ -404 +404 @@
+        // FIX: esc_html( $_REQUEST['subPage'] )   /* or esc_attr / wp_kses_post depending on context */
         echo  do_shortcode("[" . WSM_PREFIX . "_showRefferStatsBox searchengine='" . (isset($_REQUEST['subPage']) && $_REQUEST['subPage'] == 'SearchEngines' ? 1 : '') . "' ]");
```

## Cross-verified false positives

### ⚫ SQLI — `includes/wsm_db.php:2773` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/wsm_db.php
+++ b/includes/wsm_db.php
@@ -2773 +2773 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $allResult )   /* never interpolate raw */
 $allResult = $this->wsmDB->get_results($sqlQuery, ARRAY_A);
```

### ⚫ SQLI — `includes/wsm_db.php:2779` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-sqli-wpdb`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-sqli-wpdb`
- **Rationale (cross-verification):** [precision:dead_code] sink is inside a /* */ block comment (dead/deprecated code). Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/wsm_db.php
+++ b/includes/wsm_db.php
@@ -2779 +2779 @@
+// FIX: $wpdb->prepare( "... WHERE col = %s", $arrResult['data'] )   /* never interpolate raw */
 $arrResult['data'] = $this->wsmDB->get_results($sqlQuery, ARRAY_A);
```

---

```
======================================
Round Summary

Target:          wp-stats-manager
Version:         8.6
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo  do_shortcode("[" . WSM_PREFIX . "_showTopReferrerList searchengine='" . (i
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
