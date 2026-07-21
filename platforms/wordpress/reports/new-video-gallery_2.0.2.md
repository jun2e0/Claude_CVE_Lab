# Vulnerability Scan Report — `new-video-gallery` v2.0.2

- Generated: 2026-07-20 14:41:30Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `059afc4d59dbd96a24dcb40435c2c6e07c424b585b9b951c5a0e6d49a8760887`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟣 authz_review | 2 |
| ⚫ likely_false_positive | 1 |

## Findings (candidates / confirmed)

### 🟣 BROKEN_ACCESS_CONTROL — `new-video-gallery.php:180` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:vg_track_video_play`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler vg_track_video_play() writes option/meta/user/post guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['vg_analytics_nonce'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `new-video-gallery.php:179` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:vg_track_video_play`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax vg_track_video_play() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

## Cross-verified false positives

### ⚫ XSS — `includes/video-gallery-code.php:375` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** auth, capability
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/includes/video-gallery-code.php
+++ b/includes/video-gallery-code.php
@@ -375 +375 @@
+		// FIX: esc_html( $_SERVER['HTTP_HOST'] )   /* or esc_attr / wp_kses_post depending on context */
 		echo '<strong>Twitch Embed Notice (Admins Only):</strong> Twitch requires secure HTTPS contexts for all custom domain embeds (e.g. <code>free.local</code>). Please enable SSL in Local WP by clicking <strong>Trust</strong> in the SSL tab, then access your site via <strong>https://' . esc_html($_SERVER['HTTP_HOST']) . '</strong>.';
```

---

```
======================================
Round Summary

Target:          new-video-gallery
Version:         2.0.2
Finding:         broken_access_control via unauth-ajax:vg_track_video_play
Status:          authz_review
Candidates:      2  FalsePositives(x-verified): 1
Root Cause:      vg_track_video_play -> vg_track_video_play()
Knowledge:       findings/failed.json updated
Next Step:       dynamic PoC on top candidate
======================================
```
