# Vulnerability Scan Report — `wp-accessibility` v2.3.4

- Generated: 2026-07-29 03:16:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `894af74be617615d3c3604c0b0d3b739ec274a28655ac29e9a9a00030e76f76a`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |
| ⚪ needs_review | 3 |

## Findings (candidates / confirmed)

### 🟡 XSS — `wp-accessibility.php:826` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-accessibility.php
+++ b/wp-accessibility.php
@@ -826 +826 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 echo sprintf( __( 'I <a href="%s">made a donation</a> to help support this plugin', 'wp-accessibility' ), 'https://www.joedolson.com/donate/' ) . "</label>
```

### 🟢 XSS — `wp-accessibility-settings.php:267` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/wp-accessibility-settings.php
+++ b/wp-accessibility-settings.php
@@ -267 +267 @@
+// FIX: esc_html( $class )   /* or esc_attr / wp_kses_post depending on context */
 <div class="wpa-toolbar-settings <?php echo $class; ?>">
```

### 🔵 XSS — `wp-accessibility.php:1014` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine only; sink is behind guards (nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/wp-accessibility.php
+++ b/wp-accessibility.php
@@ -1014 +1014 @@
+	// FIX: esc_html( $nonce )   /* or esc_attr / wp_kses_post depending on context */
 	echo $nonce;
```

### ⚪ XSS — `wp-accessibility-stats.php:292` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-accessibility-stats.php
+++ b/wp-accessibility-stats.php
@@ -292 +292 @@
+		// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="activity-block"><div class="wpa-stats-heading"><h3>' . __( 'Pages Viewed', 'wp-accessibility' ) . '</h3><a href="' . add_query_arg( 'wpa-stats-type', $type, admin_url( 'edit.php?post_type=wpa-stats' ) ) . '">' . __( 'Page Stats', 'wp-accessibility' ) . '</a></div><ul>';
```

### ⚪ XSS — `wp-accessibility-stats.php:294` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-accessibility-stats.php
+++ b/wp-accessibility-stats.php
@@ -294 +294 @@
+		// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<div class="activity-block"><div class="wpa-stats-heading"><h3>' . __( 'User Actions', 'wp-accessibility' ) . '</h3><a href="' . add_query_arg( 'wpa-stats-type', $type, admin_url( 'edit.php?post_type=wpa-stats' ) ) . '">' . __( 'User Stats', 'wp-accessibility' ) . '</a></div><ul>';
```

### ⚪ XSS — `wp-accessibility-stats.php:681` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-accessibility-stats.php
+++ b/wp-accessibility-stats.php
@@ -681 +681 @@
+			// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 			echo '<span class="dashicons dashicons-admin-page" aria-hidden="true"></span> ' . $type;
```

### 🟣 BROKEN_ACCESS_CONTROL — `wp-accessibility-stats.php:240` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:wpa_stats_action`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. unauth-ajax handler wpa_stats_action() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['wpa-stats-action'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          wp-accessibility
Version:         2.3.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      7  FalsePositives(x-verified): 0
Root Cause:      echo sprintf( __( 'I <a href="%s">made a donation</a> to help support this plugi
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
