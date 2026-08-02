# Vulnerability Scan Report — `rss-for-yandex-turbo` v1.32

- Generated: 2026-08-02 04:39:21Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `6308c78f79802717bbb4e5acbe24e82972178d929da586873ebb4dd6a691a6e6`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚪ needs_review | 2 |

## Findings (candidates / confirmed)

### ⚪ XSS — `rss-for-yandex-turbo.php:3252` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/rss-for-yandex-turbo.php
+++ b/rss-for-yandex-turbo.php
@@ -3252 +3252 @@
+		// FIX: esc_html( $paged )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<li>'.$paged.'. <a target="_blank" href="'.get_bloginfo("url").'/feed/'.$yturbo_options['ytrssname'].'/?paged='.$paged.'">'.get_bloginfo("url").'/feed/'.$yturbo_options['ytrssname'].'/?paged='.$paged.'</a></li>';
```

### ⚪ XSS — `rss-for-yandex-turbo.php:3254` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/rss-for-yandex-turbo.php
+++ b/rss-for-yandex-turbo.php
@@ -3254 +3254 @@
+		// FIX: esc_html( $paged )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<li>'.$paged.'. <a target="_blank" href="'.get_bloginfo("url").'/?feed='.$yturbo_options['ytrssname'].'&paged='.$x.'">'.get_bloginfo("url").'/?feed='.$yturbo_options['ytrssname'].'&paged='.$paged.'</a></li>';
```

---

```
======================================
Round Summary

Target:          rss-for-yandex-turbo
Version:         1.32
Finding:         xss via echo
Status:          needs_review
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      echo '<li>'.$paged.'. <a target="_blank" href="'.get_bloginfo("url").'/feed/'.$y
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
