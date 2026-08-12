# Vulnerability Scan Report — `cookies-for-comments` v0.5.5

- Generated: 2026-08-12 02:25:19Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `525f48317891e2ea5f7966a5117baf2cf865d6dd1631caf3a1e2cd17d2250e83`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `cookies-for-comments.php:155` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/cookies-for-comments.php
+++ b/cookies-for-comments.php
@@ -155 +155 @@
+// FIX: esc_html( $input )   /* or esc_attr / wp_kses_post depending on context */
 <label><h3>What should happen to comments caught by CFC?</h3> <select name='cfc_spam'><option value='delete' <?php echo ( get_option( 'cfc_spam' ) == 'delete' ? 'selected' : '' ); ?> /> Delete <option value='spam' <?php echo ( get_option( 'cfc_spam' ) == 'spam' ? 'selected' : '' ); ?> /> Spam</select></label><br />
```

### 🔵 OPTIONS_WRITE — `cookies-for-comments.php:134` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cookies-for-comments.php
+++ b/cookies-for-comments.php
@@ -134 +134 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cfc_spam', $_POST[ 'cfc_spam' ] );
```

### 🔵 OPTIONS_WRITE — `cookies-for-comments.php:136` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cookies-for-comments.php
+++ b/cookies-for-comments.php
@@ -136 +136 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'cfc_speed', (int)$_POST[ 'cfc_speed' ] );
```

### 🔵 OPTIONS_WRITE — `cookies-for-comments.php:137` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cookies-for-comments.php
+++ b/cookies-for-comments.php
@@ -137 +137 @@
+		// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 		update_option( 'cfc_spam_message', stripslashes( $_POST[ 'cfc_spam_message' ] ) );
```

### 🔵 OPTIONS_WRITE — `cookies-for-comments.php:139` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `update_option`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches update_option, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/cookies-for-comments.php
+++ b/cookies-for-comments.php
@@ -139 +139 @@
+			// FIX: pin the option NAME to a literal allowlist and gate the write with current_user_can('manage_options') + check_admin_referer()
 			update_option( 'cfc_delivery', $_POST[ 'cfc_delivery' ] );
```

### ⚪ HEADER_INJECTION — `css.php:5` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `setcookie`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/css.php
+++ b/css.php
@@ -5 +5 @@
+		// FIX: strip CR/LF and sanitize before header( $k )
 		@setcookie( $k, time(), time()+604800, '/' );
```

---

```
======================================
Round Summary

Target:          cookies-for-comments
Version:         0.5.5
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      6  FalsePositives(x-verified): 0
Root Cause:      <label><h3>What should happen to comments caught by CFC?</h3> <select name='cfc_
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
