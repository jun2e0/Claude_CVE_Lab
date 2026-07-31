# Vulnerability Scan Report — `google-calendar-events` v4.0.7

- Generated: 2026-07-31 03:59:43Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `abfde55f65eb26bec2e8e12615c4c8117c4b1fe2c2a6f8f9798045692e127643`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 8 |

> Knowledge base has 8 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ XSS — `includes/admin/bulk-actions.php:229` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/includes/admin/bulk-actions.php
+++ b/includes/admin/bulk-actions.php
@@ -229 +229 @@
+					// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 					echo "<div class=\"{$class}\"><p>{$message}</p></div>";
```

### ⚫ SSRF — `includes/admin/ajax.php:239` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-ssrf-remote`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-ssrf-remote`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/ajax.php
+++ b/includes/admin/ajax.php
@@ -239 +239 @@
+// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 $response = wp_remote_post(
```

### ⚫ XSS — `includes/admin/pages/system-status.php:602` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/system-status.php
+++ b/includes/admin/pages/system-status.php
@@ -602 +602 @@
+// FIX: esc_html( $cell['tooltip'] )   /* or esc_attr / wp_kses_post depending on context */
 <td class="tooltip"><?php echo isset($cell['tooltip'])
```

### ⚫ XSS — `includes/admin/pages/system-status.php:606` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/includes/admin/pages/system-status.php
+++ b/includes/admin/pages/system-status.php
@@ -606 +606 @@
+// FIX: esc_html( $result_export )   /* or esc_attr / wp_kses_post depending on context */
 <td class="result" data-export="<?php echo trim($result_export); ?>"><?php echo $cell['result']; ?></td>
```

### ⚫ XSS — `third-party/symfony/translation/Resources/bin/translation-status.php:52` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [precision:vendor] vendored third-party library ('third-party'), not plugin-authored attack surface. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/third-party/symfony/translation/Resources/bin/translation-status.php
+++ b/third-party/symfony/translation/Resources/bin/translation-status.php
@@ -52 +52 @@
+// FIX: esc_html( $argv[0] )   /* or esc_attr / wp_kses_post depending on context */
 echo \str_replace('translation-status.php', $argv[0], $usageInstructions);
```

### ⚫ RCE — `includes/admin/bulk-actions.php:166` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `call_user_func`  |  **Severity hint:** critical  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/includes/admin/bulk-actions.php
+++ b/includes/admin/bulk-actions.php
@@ -166 +166 @@
+				// FIX: avoid shelling out on input; if unavoidable escapeshellarg( $this ) + allowlist
 				call_user_func($this->actions[$action]['callback'], $post_ids);
```

### ⚫ XSS — `includes/admin/updater.php:384` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. 3 engines agree input reaches echo, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/includes/admin/updater.php
+++ b/includes/admin/updater.php
@@ -384 +384 @@
+			// FIX: esc_html( $response )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<div style="background:#fff;padding:10px;">' . $response->sections['changelog'] . '</div>';
```

### ⚫ BROKEN_ACCESS_CONTROL — `includes/admin/ajax.php:28` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `authed-ajax:simcal_rated`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. Authenticated ajax rate_plugin() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          google-calendar-events
Version:         4.0.7
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 8
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
