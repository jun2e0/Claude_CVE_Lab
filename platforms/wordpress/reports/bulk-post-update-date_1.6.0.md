# Vulnerability Scan Report — `bulk-post-update-date` v1.6.0

- Generated: 2026-08-03 00:08:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `1dfa3cc467068ea6bf7e437a25e6d3a37cd68e636bd3ecc4de120987ef69dcbf`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 4 |

## Findings (candidates / confirmed)

### 🟢 XSS — `index.php:233` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -233 +233 @@
+// FIX: esc_html( $type )   /* or esc_attr / wp_kses_post depending on context */
 class="nav-tab <?php echo $type == $post_type->name ? 'nav-tab-active' : ''; ?>">
```

### 🔵 XSS — `index.php:212` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -212 +212 @@
+            // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=bulk-post-update-date&tab=posts" class="nav-tab <?php echo $tab =='posts' ? 'nav-tab-active' : ''; ?>"> <span class="dashicons dashicons-admin-post" style="padding-top: 2px;"></span> <?php _e( 'Posts') ?></a>
```

### 🔵 XSS — `index.php:213` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -213 +213 @@
+            // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=bulk-post-update-date&tab=pages" class="nav-tab <?php echo $tab =='pages' ? 'nav-tab-active' : ''; ?>"> <span class="dashicons dashicons-admin-page" style="padding-top: 2px;"></span> <?php _e( 'Pages' ) ?></a>
```

### 🔵 XSS — `index.php:247` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches echo, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -247 +247 @@
+            // FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
             <a href="?page=bulk-post-update-date&tab=comments" class="nav-tab <?php echo $tab =='comments' ? 'nav-tab-active' : ''; ?>"> <span class="dashicons dashicons-admin-comments" style="padding-top: 2px;"></span> <?php _e( 'Post Comments' ) ?></a>
```

### 🔵 LFI — `index.php:290` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `include/require`  |  **Severity hint:** high  |  **Engines:** custom, custom-df, semgrep  |  **Guards:** capability, nonce
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 3 engines agree input reaches include/require, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/index.php
+++ b/index.php
@@ -290 +290 @@
+                // FIX: use an allowlist; validate_file($tab) and restrict to a known base dir
                 include_once "$tab.php";
```

---

```
======================================
Round Summary

Target:          bulk-post-update-date
Version:         1.6.0
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      5  FalsePositives(x-verified): 0
Root Cause:      class="nav-tab <?php echo $type == $post_type->name ? 'nav-tab-active' : ''; ?>"
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
