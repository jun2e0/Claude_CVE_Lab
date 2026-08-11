# Vulnerability Scan Report — `wp-post-branches` v2.3.4

- Generated: 2026-08-11 00:24:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `56b94ff8eb6d5eb09c584399dc25011390b44e3766c6f47fe1c2bebbbe2b99b1`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟡 XSS — `wp-post-branches.php:136` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/wp-post-branches.php
+++ b/wp-post-branches.php
@@ -136 +136 @@
+// FIX: esc_html( $old_id )   /* or esc_attr / wp_kses_post depending on context */
 echo '<div id="wpbs_notice" class="updated fade"><p>' . sprintf( __( "This post is a copy of the post id <a href='%s' target='__blank' >%s</a> Overwrite the original post by pressing the publish button.", WPBS_DOMAIN ),  get_permalink($old_id), $old_id ) . '</p></div>';
```

### ⚪ CONTENT_DELETE — `wp-post-branches.php:270` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `wp_delete_post`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/wp-post-branches.php
+++ b/wp-post-branches.php
@@ -270 +270 @@
+	// FIX: verify ownership (post_author / current_user_can('delete_post', $id)) before deleting, and add a nonce
 	wp_delete_post( $id );
```

---

```
======================================
Round Summary

Target:          wp-post-branches
Version:         2.3.4
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '<div id="wpbs_notice" class="updated fade"><p>' . sprintf( __( "This post 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
