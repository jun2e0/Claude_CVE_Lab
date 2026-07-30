# Vulnerability Scan Report — `feed2post-ircf` v1.55

- Generated: 2026-07-30 01:13:37Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `a8bb566713eb66425236fb1ebebedf8076598223879bd72565c864ba7b10ac27`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 1 |
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 2 |
| ⚪ needs_review | 3 |
| ⚫ likely_false_positive | 5 |

## Findings (candidates / confirmed)

### 🟠 OPEN_REDIRECT — `feed2post.php:761` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_redirect with no sanitizer/guard on the path. Dataflow: OPEN_REDIRECT candidate via dataflow [multi-hop]: taint reaches wp_redirect

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -761 +761 @@
+  // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
   wp_redirect( $redirect_to );
```

### 🟡 XSS — `feed2post.php:731` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -731 +731 @@
+// FIX: esc_html( $notice['type'] )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="feed2post_admin_notice" class="notice notice-' . esc_attr($notice['type']) . '"><p>' . $notice['message'];
```

### 🔵 XSS — `feed2post.php:619` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -619 +619 @@
+    // FIX: esc_html( $content )   /* or esc_attr / wp_kses_post depending on context */
     echo $content;
```

### 🔵 LFI — `feed2post.php:660` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -660 +660 @@
+    // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
     $content = file_get_contents( $_FILES['feed_fields_import']['tmp_name'] );
```

### ⚪ OPEN_REDIRECT — `feed2post.php:938` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -938 +938 @@
+  // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
   wp_redirect( $redirect_to );
```

### ⚪ OPEN_REDIRECT — `feed2post.php:964` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -964 +964 @@
+  // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
   wp_redirect( $redirect_to );
```

### ⚪ OPEN_REDIRECT — `feed2post.php:1008` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -1008 +1008 @@
+  // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
   wp_redirect( $redirect_to );
```

## Cross-verified false positives

### ⚫ OPEN_REDIRECT — `feed2post.php:587` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -587 +587 @@
+  // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
   wp_redirect( $redirect_to );
```

### ⚫ OPEN_REDIRECT — `feed2post.php:628` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -628 +628 @@
+    // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
     wp_redirect( $redirect_to );
```

### ⚫ OPEN_REDIRECT — `feed2post.php:692` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -692 +692 @@
+  // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
   wp_redirect( $redirect_to );
```

### ⚫ OPEN_REDIRECT — `feed2post.php:869` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -869 +869 @@
+  // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
   wp_redirect( $redirect_to );
```

### ⚫ OPEN_REDIRECT — `feed2post.php:912` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `wp_redirect`  |  **Severity hint:** low  |  **Engines:** custom  |  **Guards:** capability
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=unknown; ownership/cap-guard=yes. Custom engine only; sink is behind guards (capability). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/feed2post.php
+++ b/feed2post.php
@@ -912 +912 @@
+  // FIX: wp_safe_redirect( wp_validate_redirect( $redirect_to, home_url() ) )
   wp_redirect( $redirect_to );
```

---

```
======================================
Round Summary

Target:          feed2post-ircf
Version:         1.55
Finding:         open_redirect via wp_redirect
Status:          likely_true_positive
Candidates:      7  FalsePositives(x-verified): 5
Root Cause:      wp_redirect( $redirect_to );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
