# Vulnerability Scan Report — `sassy-social-share` v3.3.79

- Generated: 2026-07-24 13:32:00Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `2cc77809a05c833718e5d8fd5e897ed36530a152940cdc870e0136f5aca896dc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 1 |

## Cross-verified false positives

### ⚫ XSS — `public/class-sassy-social-share-public.php:1481` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Custom engine saw a class sanitizer on the taint path; neither semgrep nor the dataflow engine corroborated a tainted flow.

**Suggested fix (diff):**

```diff
--- a/public/class-sassy-social-share-public.php
+++ b/public/class-sassy-social-share-public.php
@@ -1481 +1481 @@
+			// FIX: esc_html( $_GET['heateor_mastodon_share'] )   /* or esc_attr / wp_kses_post depending on context */
 			<div id="heateor_sss_sharing_more_providers" style="height: auto;"><button id="heateor_sss_mastodon_popup_close" class="close-button separated"><img src="<?php echo plugins_url( '../images/close.png', __FILE__ ) ?>"></button><div id="heateor_sss_sharing_more_content"><div class="all-services" style="height:auto"><div class="filter"><center><?php _e( 'Your Mastodon Instance', 'sassy-social-share' ); ?></center><input type="text" id="heateor_sss_mastodon_instance" placeholder="https://mastodon.social" class="search"><center><input type="button" class="heateor_sss_mastodon_popup_button" value="<?php _e( 'Submit', 'sassy-social-share' ); ?>" onclick="var heateorMastodonInstance = document.getElementById('heateor_sss_mastodon_instance').value.trim(), heateorMastodonAnchor = '<?php echo strpos( urldecode( $_GET['heateor_mastodon_share'] ), 'https://mastodon.social/share?text=' ) === 0 ? esc_js( esc_url( urldecode( trim( $_GET['heateor_mastodon_share'] ) ) ) ) : '' ?>'; heateorMastShareURL = heateorMastodonInstance ? heateorMastodonAnchor.replace('https://mastodon.social', heateorMastodonInstance) : heateorMastodonAnchor;location.href = heateorMastShareURL;"></center></div></div><div class="footer-panel"></div></div></div><div id="heateor_sss_mastodon_popup_bg"></div>
```

---

```
======================================
Round Summary

Target:          sassy-social-share
Version:         3.3.79
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 1
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
