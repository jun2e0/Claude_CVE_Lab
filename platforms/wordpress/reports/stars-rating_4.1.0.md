# Vulnerability Scan Report — `stars-rating` v4.1.0

- Generated: 2026-07-29 01:27:29Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `00eda194181389470502bd0e608c944ad00320de311e6cdbf6692fbb083a3e0d`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟢 likely_true_positive_dataflow | 1 |
| 🟣 authz_review | 1 |

## Findings (candidates / confirmed)

### 🟢 FILE_UPLOAD — `public/stars-rating-review-photos.php:359` (medium confidence)

- **Verdict:** likely_true_positive_dataflow
- **Sink:** `move_uploaded_file`  |  **Severity hint:** high  |  **Engines:** custom-df  |  **Guards:** none
- **Rationale (cross-verification):** Interprocedural/second-order dataflow flagged this; the single-line custom pass and semgrep did not. This is exactly the cross-function flow the regex engine cannot model. FILE_UPLOAD candidate via dataflow [multi-hop]: taint reaches move_uploaded_file

**Suggested fix (diff):**

```diff
--- a/public/stars-rating-review-photos.php
+++ b/public/stars-rating-review-photos.php
@@ -359 +359 @@
+// FIX: wp_check_filetype_and_ext() + enforce allowed MIME/extension
 } elseif ( move_uploaded_file( $tmp, $dest ) ) {
```

### 🟣 BROKEN_ACCESS_CONTROL — `public/stars-rating-likes.php:83` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:sr_vote`  |  **Severity hint:** high  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler handle_vote_guest() reads/renders post content or meta (via a helper it calls), writes option/meta/user/post (via a helper it calls) guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. nonce action(s) ['sr_vote_'] are minted via wp_create_nonce/wp_nonce_field in the plugin (a page visitor can read the token).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          stars-rating
Version:         4.1.0
Finding:         file_upload via move_uploaded_file
Status:          likely_true_positive_dataflow
Candidates:      2  FalsePositives(x-verified): 0
Root Cause:      } elseif ( move_uploaded_file( $tmp, $dest ) ) {
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
