# Vulnerability Scan Report — `tlp-team` v5.0.16

- Generated: 2026-07-28 23:32:46Z
- WordPress:   |  PHP:   |  Image: wordpress:latest
- Plugin SHA256: `df8606953450cae7bdeaefac697366069975e83ff1611fbf9226e37d58cbef71`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🟡 likely_true_positive_semgrep | 6 |
| 🟣 authz_review | 5 |

## Findings (candidates / confirmed)

### 🟡 DESERIALIZE — `app/Controllers/Frontend/Ajax/LoadMore.php:71` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Frontend/Ajax/LoadMore.php
+++ b/app/Controllers/Frontend/Ajax/LoadMore.php
@@ -71 +71 @@
+// FIX: json_decode($allCol) OR unserialize($allCol, ['allowed_classes' => false])
 $allCol     = ! empty( $scMeta['ttp_column'][0] ) ? unserialize( $scMeta['ttp_column'][0] ) : [];
```

### 🟡 DESERIALIZE — `app/Controllers/Frontend/Ajax/LoadMore.php:91` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Frontend/Ajax/LoadMore.php
+++ b/app/Controllers/Frontend/Ajax/LoadMore.php
@@ -91 +91 @@
+// FIX: json_decode($customImgSize) OR unserialize($customImgSize, ['allowed_classes' => false])
 $customImgSize   = ( ! empty( $scMeta['ttp_custom_image_size'][0] ) ? unserialize( $scMeta['ttp_custom_image_size'][0] ) : [] );
```

### 🟡 DESERIALIZE — `app/Controllers/Frontend/Ajax/LoadMore.php:187` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Frontend/Ajax/LoadMore.php
+++ b/app/Controllers/Frontend/Ajax/LoadMore.php
@@ -187 +187 @@
+// FIX: json_decode($cOpt) OR unserialize($cOpt, ['allowed_classes' => false])
 $cOpt                   = isset( $scMeta['carousel'][0] ) ? unserialize( $scMeta['carousel'][0] ) : [];
```

### 🟡 DESERIALIZE — `app/Controllers/Frontend/Ajax/MultiPopup.php:68` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Frontend/Ajax/MultiPopup.php
+++ b/app/Controllers/Frontend/Ajax/MultiPopup.php
@@ -68 +68 @@
+// FIX: json_decode($tlp_skill) OR unserialize($tlp_skill, ['allowed_classes' => false])
 $tlp_skill                = unserialize( get_post_meta( $post->ID, 'skill', true ) );
```

### 🟡 DESERIALIZE — `app/Controllers/Frontend/Ajax/SinglePopup.php:68` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Frontend/Ajax/SinglePopup.php
+++ b/app/Controllers/Frontend/Ajax/SinglePopup.php
@@ -68 +68 @@
+// FIX: json_decode($tlp_skill) OR unserialize($tlp_skill, ['allowed_classes' => false])
 $tlp_skill                = $tlp_skill ? unserialize( $tlp_skill ) : [];
```

### 🟡 DESERIALIZE — `app/Controllers/Frontend/Ajax/SmartPopup.php:73` (medium confidence)

- **Verdict:** likely_true_positive_semgrep
- **Sink:** `rt-wp-object-injection-unserialize`  |  **Severity hint:** ERROR  |  **Engines:** semgrep  |  **Guards:** none
- **Semgrep rule:** `rules.rt-wp-object-injection-unserialize`
- **Rationale (cross-verification):** [authz] entry=unauth; ownership/cap-guard=no. Semgrep taint flow flagged this (possibly interprocedural); the custom engine's file-local pass missed it. Warrants review.

**Suggested fix (diff):**

```diff
--- a/app/Controllers/Frontend/Ajax/SmartPopup.php
+++ b/app/Controllers/Frontend/Ajax/SmartPopup.php
@@ -73 +73 @@
+// FIX: json_decode($tlp_skill) OR unserialize($tlp_skill, ['allowed_classes' => false])
 $tlp_skill                = unserialize( get_post_meta( $post->ID, 'skill', true ) );
```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Frontend/Ajax/LoadMore.php:32` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:ttp_Layout_Ajax_Action`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler response() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Frontend/Ajax/MultiPopup.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tlp_multi_popup_single`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler response() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Frontend/Ajax/SinglePopup.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tlp_md_popup_single`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler response() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Frontend/Ajax/SmartPopup.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:tlp_team_smart_popup`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler response() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

### 🟣 BROKEN_ACCESS_CONTROL — `app/Controllers/Frontend/Ajax/SpecialLayout.php:30` (medium confidence)

- **Verdict:** authz_review
- **Sink:** `unauth-ajax:rtGetSpecialLayoutData`  |  **Severity hint:** medium  |  **Engines:** authz  |  **Guards:** nonce
- **Rationale (cross-verification):** unauth-ajax handler response() reads/renders post content or meta guarded ONLY by a nonce. For a logged-out caller a WordPress nonce is a shared/public CSRF token, NOT authorization — no capability/ownership check. (verify the nonce is not rendered on a public page).

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          tlp-team
Version:         5.0.16
Finding:         deserialize via rt-wp-object-injection-unserialize
Status:          likely_true_positive_semgrep
Candidates:      11  FalsePositives(x-verified): 0
Root Cause:      $allCol     = ! empty( $scMeta['ttp_column'][0] ) ? unserialize( $scMeta['ttp_co
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
