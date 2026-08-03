# Vulnerability Scan Report — `trustpulse-api` v1.2.5

- Generated: 2026-08-03 05:26:26Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `ec1a76d2260af28b8603c5b8dd0895d0d7a9c1ae06036ccd0ea24e151b760462`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| ⚪ needs_review | 1 |

## Findings (candidates / confirmed)

### 🟢 PLUGIN_INSTALL — `TPAPI/RestApi.php:144` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `activate_plugin`  |  **Severity hint:** critical  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. PLUGIN_INSTALL candidate via dataflow [multi-hop]: taint reaches activate_plugin

**Suggested fix (diff):**

```diff
--- a/TPAPI/RestApi.php
+++ b/TPAPI/RestApi.php
@@ -144 +144 @@
+// FIX: require current_user_can('install_plugins'|'activate_plugins') and a nonce; never take the plugin/theme slug from an unauthenticated request
 return new WP_REST_Response( $plugins->activate_plugin( $which ), 200 );
```

### ⚪ XSS — `views/partials/trustpulse-woocommerce-webhooks.php:10` (medium confidence)

- **Verdict:** needs_review
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom  |  **Guards:** none
- **Rationale (cross-verification):** Only the custom regex engine flagged this; semgrep/dataflow did not corroborate. Could be a real flow they can't model, or a false positive.

**Suggested fix (diff):**

```diff
--- a/views/partials/trustpulse-woocommerce-webhooks.php
+++ b/views/partials/trustpulse-woocommerce-webhooks.php
@@ -10 +10 @@
+		// FIX: esc_html( $id )   /* or esc_attr / wp_kses_post depending on context */
 		<div id="widget-<?php echo $id; ?>" class="webhook__group <?php echo $id === $target_campaign_id ? 'highlighted' : ''; ?>">
```

---

```
======================================
Round Summary

Target:          trustpulse-api
Version:         1.2.5
Finding:         plugin_install via activate_plugin
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      return new WP_REST_Response( $plugins->activate_plugin( $which ), 200 );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
