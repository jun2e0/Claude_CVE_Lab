# Vulnerability Scan Report — `import-xml-feed` v2.1.6

- Generated: 2026-07-27 02:53:04Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `b46630914e7322b149cc145b556a3dd1fa2c57cad165110a249962b96ec89f0f`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 2 |
| ⚫ likely_false_positive | 2 |

## Findings (candidates / confirmed)

### 🟡 XSS — `moove-actions.php:90` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/moove-actions.php
+++ b/moove-actions.php
@@ -90 +90 @@
+// FIX: esc_html( $read_xml )   /* or esc_attr / wp_kses_post depending on context */
 echo $read_xml;
```

### 🟡 XSS — `moove-actions.php:111` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-xss-echo`  |  **Severity hint:** WARNING  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-xss-echo`
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/moove-actions.php
+++ b/moove-actions.php
@@ -111 +111 @@
+// FIX: esc_html( $create_post )   /* or esc_attr / wp_kses_post depending on context */
 echo $create_post;
```

## Cross-verified false positives

### ⚫ DESERIALIZE — `moove-actions.php:328` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/moove-actions.php
+++ b/moove-actions.php
@@ -328 +328 @@
+// FIX: json_decode($new_value) OR unserialize($new_value, ['allowed_classes' => false])
 $new_value = maybe_unserialize( $meta_value[0] );
```

### ⚫ PATH_TRAVERSAL — `moove-actions.php:266` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [precision:ownership_gated] state-changing sink is behind an ownership/capability check; not reachable unauthenticated. [authz] entry=authed; ownership/cap-guard=yes. 2 engines agree input reaches file_put_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/moove-actions.php
+++ b/moove-actions.php
@@ -266 +266 @@
+						// FIX: sanitize_file_name( basename( $target_dir ) ) + base-dir containment check
 						file_put_contents( $target_dir, $xml, FILE_APPEND | LOCK_EX );
```

---

```
======================================
Round Summary

Target:          import-xml-feed
Version:         2.1.6
Finding:         xss via rt-wp-xss-echo
Status:          likely_true_positive_semgrep
Candidates:      2  FalsePositives(x-verified): 2
Root Cause:      echo $read_xml;
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
