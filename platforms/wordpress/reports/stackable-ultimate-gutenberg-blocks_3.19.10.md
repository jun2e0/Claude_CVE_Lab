# Vulnerability Scan Report — `stackable-ultimate-gutenberg-blocks` v3.19.10

- Generated: 2026-07-29 05:15:52Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `cf0bba8eb08d28e74c0904faea453dfef6eb05141894ec715ebd1dbe701aa665`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟠 likely_true_positive | 2 |
| 🟣 authz_review | 2 |

## Findings (candidates / confirmed)

### 🟠 SSRF — `src/deprecated/v2/design-library/init.php:116` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `wp_remote`  |  **Severity hint:** medium  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches wp_remote with no sanitizer/guard on the path. Dataflow: SSRF candidate via dataflow [multi-hop]: taint reaches wp_remote

**Suggested fix (diff):**

```diff
--- a/src/deprecated/v2/design-library/init.php
+++ b/src/deprecated/v2/design-library/init.php
@@ -116 +116 @@
+				// FIX: wp_http_validate_url( $response ) + host allowlist before the request
 				$response = wp_remote_get( Stackable_Design_Library::get_cdn_url() . 'library/block-' . $block . '.json' );
```

### 🟠 FILE_UPLOAD — `src/design-library/init.php:166` (high confidence)

- **Verdict:** likely_true_positive
- **Sink:** `download_url`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** none
- **Rationale (cross-verification):** 2 independent engines (custom, custom-df) agree tainted input reaches download_url with no sanitizer/guard on the path. Dataflow: FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches download_url

**Suggested fix (diff):**

```diff
--- a/src/design-library/init.php
+++ b/src/design-library/init.php
@@ -166 +166 @@
+			// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 			$temp_filepath = download_url( $url );
```

### 🟣 BROKEN_ACCESS_CONTROL — `plugin.php:165` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stackable_notice_gutenberg_plugin_ignore`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** none
- **Rationale (cross-verification):** [authz] entry=authed; ownership/cap-guard=no. Authenticated ajax stackable_notice_gutenberg_plugin_ignore() writes state with no capability/ownership check (guards=none); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `src/deprecated/v2/disabled-blocks.php:27` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `authed-ajax:stackable_update_disable_blocks_v2`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** Authenticated ajax ajax_update_disable_blocks() writes state with no capability/ownership check (guards=['nonce']); any logged-in user (subscriber+) can invoke it. Possible privilege escalation / broken access control.

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          stackable-ultimate-gutenberg-blocks
Version:         3.19.10
Finding:         ssrf via wp_remote
Status:          likely_true_positive
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $response = wp_remote_get( Stackable_Design_Library::get_cdn_url() . 'library/bl
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
