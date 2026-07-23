# Vulnerability Scan Report — `gn-publisher` v1.5.28

- Generated: 2026-07-23 04:11:51Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `63be2a66444254f9fa3756588429c92a9e4051ebda2325da475697a66cf261b0`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 3 |
| 🔵 inconclusive_authgated | 1 |

## Findings (candidates / confirmed)

### 🟢 DESERIALIZE — `controllers/admin/class-gnpub-sitemap.php:59` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `unserialize`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. DESERIALIZE candidate via dataflow [second-order stored->read]: taint reaches unserialize

**Suggested fix (diff):**

```diff
--- a/controllers/admin/class-gnpub-sitemap.php
+++ b/controllers/admin/class-gnpub-sitemap.php
@@ -59 +59 @@
+// FIX: json_decode($options) OR unserialize($options, ['allowed_classes' => false])
 $options 				=	unserialize( $options_data );
```

### 🟢 XSS — `controllers/admin/class-gnpub-sitemap.php:98` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/admin/class-gnpub-sitemap.php
+++ b/controllers/admin/class-gnpub-sitemap.php
@@ -98 +98 @@
+// FIX: esc_html( $post_types )   /* or esc_attr / wp_kses_post depending on context */
 <input class="gnpub_checkbox double" id="gnpub_news_sitemap_include_post_types_post" type="checkbox" name="gnpub_news_sitmap[news_sitemap_include_post_types][post]" <?php if(!empty($post_types) && isset($post_types['post']) && $post_types['post'] == 'post'){ echo 'checked="checked"'; } ?>  value="post" />
```

### 🟢 XSS — `controllers/admin/class-gnpub-sitemap.php:104` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `echo`  |  **Severity hint:** medium  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. XSS candidate via dataflow [second-order stored->read]: taint reaches echo

**Suggested fix (diff):**

```diff
--- a/controllers/admin/class-gnpub-sitemap.php
+++ b/controllers/admin/class-gnpub-sitemap.php
@@ -104 +104 @@
+// FIX: esc_html( $post_types )   /* or esc_attr / wp_kses_post depending on context */
 <input class="gnpub_checkbox" id="gnpub_news_sitemap_include_post_types_attachment" type="checkbox" name="gnpub_news_sitmap[news_sitemap_include_post_types][attachment]" <?php if(!empty($post_types) && isset($post_types['attachment']) && $post_types['attachment'] == 'attachment'){ echo 'checked="checked"'; } ?> value="attachment" />
```

### 🔵 LFI — `controllers/admin/class-gnpub-indexing.php:247` (medium confidence)

- **Verdict:** inconclusive_authgated
- **Sink:** `file_get_contents`  |  **Severity hint:** high  |  **Engines:** custom, custom-df  |  **Guards:** capability, nonce
- **Rationale (cross-verification):** [authz] entry=unknown; ownership/cap-guard=yes. 2 engines agree input reaches file_get_contents, but the code path is guarded (capability, nonce); exploitability likely needs CSRF/privilege context.

**Suggested fix (diff):**

```diff
--- a/controllers/admin/class-gnpub-indexing.php
+++ b/controllers/admin/class-gnpub-indexing.php
@@ -247 +247 @@
+					// FIX: use an allowlist; validate_file($file_contents) and restrict to a known base dir
 					$file_contents 	=	sanitize_textarea_field( file_get_contents( $_FILES['gnpub_index_json_file']['tmp_name'] ) );
```

---

```
======================================
Round Summary

Target:          gn-publisher
Version:         1.5.28
Finding:         deserialize via unserialize
Status:          likely_true_positive_dataflow
Candidates:      4  FalsePositives(x-verified): 0
Root Cause:      $options 				=	unserialize( $options_data );
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
