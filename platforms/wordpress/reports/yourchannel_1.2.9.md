# Vulnerability Scan Report — `yourchannel` v1.2.9

- Generated: 2026-08-06 04:44:09Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0a880be1a1d8646972ae887fde2289fc3433669f9df82f67cdbf2f163fe0a3e5`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 5 |
| 🔶 axis_review | 1 |
| 🟣 authz_review | 6 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 6 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟠 XSS — `YourChannel.php:432` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/YourChannel.php
+++ b/YourChannel.php
@@ -432 +432 @@
+		// FIX: esc_html( $down['meta'] )   /* or esc_attr / wp_kses_post depending on context */
 		if(!$down['meta']['channel'] || !$down['meta']['apikey']) {echo 0; die();}
```

### 🟠 OPTIONS_WRITE — `YourChannel.php:447` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/YourChannel.php
+++ b/YourChannel.php
@@ -447 +447 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			$re = update_option($key, $down);
```

### 🟠 OPTIONS_WRITE — `YourChannel.php:459` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/YourChannel.php
+++ b/YourChannel.php
@@ -459 +459 @@
+					// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 					$re = update_option($down['meta']['key'], $down);
```

### 🟠 XSS — `YourChannel.php:503` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 3 independent engines (custom, custom-df, semgrep) agree tainted input reaches echo with no sanitizer/guard on the path. Dataflow: XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/YourChannel.php
+++ b/YourChannel.php
@@ -503 +503 @@
+		// FIX: esc_html( $this )   /* or esc_attr / wp_kses_post depending on context */
 		echo update_option('yrc_lang_terms', $this->validate($lang));
```

### 🟠 OPTIONS_WRITE — `YourChannel.php:503` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 independent engines (custom, custom-df) agree tainted input reaches update_option with no sanitizer/guard on the path. Dataflow: OPTIONS_WRITE candidate via dataflow [multi-hop]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/YourChannel.php
+++ b/YourChannel.php
@@ -503 +503 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		echo update_option('yrc_lang_terms', $this->validate($lang));
```

### 🟢 OPTIONS_WRITE — `YourChannel.php:487` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. OPTIONS_WRITE candidate via dataflow [second-order stored->read]: taint reaches update_option

**Suggested fix (diff):**

```diff
--- a/YourChannel.php
+++ b/YourChannel.php
@@ -487 +487 @@
+// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 update_option('yrc_keys', $keys);
```

### ⚪ XSS — `YourChannel.php:432` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `die/exit`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/YourChannel.php
+++ b/YourChannel.php
@@ -432 +432 @@
+		// FIX: esc_html( $down['meta'] )   /* or esc_attr / wp_kses_post depending on context */
 		if(!$down['meta']['channel'] || !$down['meta']['apikey']) {echo 0; die();}
```

### 🟣 BROKEN_ACCESS_CONTROL — `YourChannel.php:62` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yrc_save`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax save() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `YourChannel.php:64` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yrc_delete`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax delete() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `YourChannel.php:66` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yrc_save_lang`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax saveLang() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `YourChannel.php:67` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yrc_delete_lang`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax deleteLang() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `YourChannel.php:68` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yrc_clear_keys`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax clearKeys() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `YourChannel.php:69` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:yrc_clear_cache`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax clearCache() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🔶 BROKEN_ACCESS_CONTROL — `YourChannel.php:661` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `arbitrary option NAME`  |  **Severity hint:** medium  |  **Engines:** axes  |  **Guards:** reach:NO-GUARD, write:CRITICAL
- **Axis:** `axes/nonce`
- **Rationale (cross-verification):** axis nonce: handler upgradeNagDismiss is [NO-GUARD | CRITICAL] with guard=wp_ajax_yrc_upgrade_nag_dismiss and no capability check

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          yourchannel
Version:         1.2.9
Finding:         xss via echo
Status:          likely_true_positive
Candidates:      14  FalsePositives(x-verified): 0
Root Cause:      if(!$down['meta']['channel'] || !$down['meta']['apikey']) {echo 0; die();}
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
