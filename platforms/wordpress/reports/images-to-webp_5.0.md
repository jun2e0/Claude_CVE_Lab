# Vulnerability Scan Report — `images-to-webp` v5.0

- Generated: 2026-08-17 10:31:48Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `61e3a5b65faf236ba7bd8b8bab9043d89287ba80c0924a3c4abdd0cc8b78ced2`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 1 |
| 🔵 inconclusive_authgated | 3 |
| ⚪ needs_review | 1 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟡 LFI — `images-to-webp.php:230` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-lfi-include`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-lfi-include`
- **Rationale (cross-verification):** Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/images-to-webp.php
+++ b/images-to-webp.php
@@ -230 +230 @@
+// FIX: use an allowlist; validate_file($this) and restrict to a known base dir
 include_once 'tabs/tab-' . $this->tab . '.php'; ?>
```

### 🔵 PATH_TRAVERSAL — `images-to-webp.php:268` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. 2 engines agree input reaches scandir, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/images-to-webp.php
+++ b/images-to-webp.php
@@ -268 +268 @@
+			// FIX: sanitize_file_name( basename( $directories ) ) + base-dir containment check
 			$directories = scandir( $dir );
```

### 🔵 PATH_TRAVERSAL — `images-to-webp.php:340` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/images-to-webp.php
+++ b/images-to-webp.php
@@ -340 +340 @@
+					// FIX: sanitize_file_name( basename( $files ) ) + base-dir containment check
 					$files = scandir( $folder );
```

### 🔵 PATH_TRAVERSAL — `images-to-webp.php:358` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_put_contents`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Custom engine only; sink is behind guards (capability, nonce). Needs second-engine or dynamic confirmation.

**Suggested fix (diff):**

```diff
--- a/images-to-webp.php
+++ b/images-to-webp.php
@@ -358 +358 @@
+									// FIX: sanitize_file_name( basename( $webp_processed_file ) ) + base-dir containment check
 									file_put_contents( $webp_processed_file, $folder . '/' . $file, LOCK_EX );
```

### ⚪ PATH_TRAVERSAL — `images-to-webp.php:301` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `scandir`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/images-to-webp.php
+++ b/images-to-webp.php
@@ -301 +301 @@
+							// FIX: sanitize_file_name( basename( $subfolders ) ) + base-dir containment check
 							$subfolders = scandir( $folder );
```

## Cross-verified false positives

### ⚫ XSS — `tabs/tab-general.php:66` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** nonce
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/tabs/tab-general.php
+++ b/tabs/tab-general.php
@@ -66 +66 @@
+// FIX: esc_html( $_POST['plugin_sent'] )   /* or esc_attr / wp_kses_post depending on context */
 if( isset( $_POST['plugin_sent'] ) && check_admin_referer('itw_general') ) echo '<div class="updated"><p>' . esc_html__( 'Settings saved.', 'images-to-webp' ) . '</p></div>'; ?>
```

---

```
======================================
Round Summary

Target:          images-to-webp
Version:         5.0
Finding:         lfi via rt-wp-lfi-include
Status:          likely_true_positive_semgrep
Candidates:      5  FalsePositives(x-verified): 1
Root Cause:      include_once 'tabs/tab-' . $this->tab . '.php'; ?>
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
