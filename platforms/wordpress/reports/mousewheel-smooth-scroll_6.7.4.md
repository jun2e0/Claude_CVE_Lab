# Vulnerability Scan Report — `mousewheel-smooth-scroll` v6.7.4

- Generated: 2026-07-27 04:32:05Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `124bd618ad14f0bcdecb505d94bd75da7208b4efb36ca388bb1c40d4ec07f380`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔵 inconclusive_authgated | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🔵 XSS — `mousewheel-smooth-scroll.php:200` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** nonce
- **Rationale (cross-verification):** 2 engines agree input reaches echo, but the code path is guarded (nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/mousewheel-smooth-scroll.php
+++ b/mousewheel-smooth-scroll.php
@@ -200 +200 @@
+			// FIX: esc_html( $_POST['wpmss_nonce'] )   /* or esc_attr / wp_kses_post depending on context */
 			<?php if( isset( $_POST['wpmss_nonce'] ) ) echo '<div id="message" class="below-h2 updated"><p>' . __('Settings saved.') . '</p></div>' ?>
```

### ⚪ XSS — `mousewheel-smooth-scroll.php:128` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/mousewheel-smooth-scroll.php
+++ b/mousewheel-smooth-scroll.php
@@ -128 +128 @@
+			// FIX: esc_html( $tab )   /* or esc_attr / wp_kses_post depending on context */
 			<a class="nav-tab <?php echo ( $tab == $current ) ? "nav-tab-active" : "" ?>" href="?page=<?php echo basename( __FILE__ ) ?>&amp;tab=<?php echo $tab ?>"><?php echo $name ?></a>
```

---

```
======================================
Round Summary

Target:          mousewheel-smooth-scroll
Version:         6.7.4
Finding:         xss via echo
Status:          inconclusive_authgated
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      <?php if( isset( $_POST['wpmss_nonce'] ) ) echo '<div id="message" class="below-
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
