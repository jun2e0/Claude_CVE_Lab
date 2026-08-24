# Vulnerability Scan Report — `shared-files` v1.7.70

- Generated: 2026-08-24 07:24:07Z
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `13268e5354b02ca865422f5465c15e6180d01c57b0046eb65623d42046aa4dfc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| 🔶 axis_review | 12 |

## Findings (candidates / confirmed)

### 🔶 FILE_UPLOAD — `admin/class-sf-admin-sync-files.php:218` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** axis upload: NO-EXT-CHECK in handle_file_upload (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:85` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_sf_embed_post_title, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:88` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_sf_upload_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:120` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_sf_description, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:143` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from FILES reaches a maybe_unserialize store (key=_sf_filename, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:178` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_sf_external_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:180` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from FILES reaches a maybe_unserialize store (key=_sf_filename, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:206` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_sf_embed_post_title, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:208` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_sf_upload_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:240` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_sf_description, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:245` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_sf_external_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### 🔶 PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:247` (medium confidence)

- **Verdict:** axis_review
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** axis poi: WRITER from FILES reaches a maybe_unserialize store (key=_sf_filename, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          shared-files
Version:         1.7.70
Finding:         file_upload via NO-EXT-CHECK
Status:          axis_review
Candidates:      12  FalsePositives(x-verified): 0
Root Cause:      no whitelist and no blacklist in this function
Knowledge:       findings/ + failed/ shards updated
Next Step:       dynamic PoC on top candidate
======================================
```
