# Vulnerability Scan Report — `image-hover-effects-ultimate-visual-composer` v3.0.2

- Generated: 2026-07-26 14:59:34Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `0772fa8b46e787fde9749937dcab69bb2090ed5698926a2d1db270041ced03e8`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🔵 inconclusive_authgated | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 XSS — `Includes/Admin/Pages/Home.php:84` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [multi-hop]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/Includes/Admin/Pages/Home.php
+++ b/Includes/Admin/Pages/Home.php
@@ -84 +84 @@
+// FIX: esc_html( $new_slug )   /* or esc_attr / wp_kses_post depending on context */
 echo '<script type="text/javascript"> document.location.href = "' . $new_slug . '"; </script>';
```

### 🔵 LFI — `Includes/Admin/Pages/Home.php:70` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/Includes/Admin/Pages/Home.php
+++ b/Includes/Admin/Pages/Home.php
@@ -70 +70 @@
+                    // FIX: use an allowlist; validate_file($content) and restrict to a known base dir
                     $content = json_decode( file_get_contents( $_FILES['importoxilabflipboxfile']['tmp_name'] ), true );
```

### 🟣 BROKEN_ACCESS_CONTROL — `Classes/Support_Reviews.php:102` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:oxilab_flip_notice_dissmiss`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax notice_dissmiss() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          image-hover-effects-ultimate-visual-composer
Version:         3.0.2
Finding:         xss via echo
Status:          likely_true_positive_dataflow
Candidates:      3  FalsePositives(x-verified): 0
Root Cause:      echo '<script type="text/javascript"> document.location.href = "' . $new_slug . 
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
