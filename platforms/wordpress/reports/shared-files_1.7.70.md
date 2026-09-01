# Vulnerability Scan Report — `shared-files` v1.7.70

- Generated: 2026-09-01 06:54:01Z
- Target type: plugin
- WordPress: 7.0.1  |  PHP: 8.3.32  |  Image: wordpress:latest
- Plugin SHA256: `13268e5354b02ca865422f5465c15e6180d01c57b0046eb65623d42046aa4dfc`
- Engines: engine1=custom-taint, engine1b=dataflow (interproc/2nd-order), engine2=semgrep, engine4=authz

## Summary

| Verdict | Count |
|---|---|
| ⚫ likely_false_positive | 12 |

> Knowledge base has 12 prior record(s) for this plugin (consulted to avoid repeat false positives).

## Cross-verified false positives

### ⚫ FILE_UPLOAD — `admin/class-sf-admin-sync-files.php:218` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `NO-EXT-CHECK`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/upload`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis upload: NO-EXT-CHECK in handle_file_upload (reach=AJAX-AUTH) - no whitelist and no blacklist in this function

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:85` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_sf_embed_post_title, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:88` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_sf_upload_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:120` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_sf_description, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:143` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from FILES reaches a maybe_unserialize store (key=_sf_filename, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:178` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_sf_external_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:180` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from FILES reaches a maybe_unserialize store (key=_sf_filename, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:206` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_sf_embed_post_title, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:208` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from REQUEST reaches a maybe_unserialize store (key=_sf_upload_id, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:240` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_sf_description, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:245` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from UNSLASHED-REQUEST reaches a maybe_unserialize store (key=_sf_external_url, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

### ⚫ PHP_OBJECT_INJECTION — `public/class-sf-public-file-upload.php:247` (low confidence)

- **Verdict:** likely_false_positive
- **Sink:** `WRITER`  |  **Severity hint:** high  |  **Engines:** axes  |  **Guards:** guard:NO-CAP
- **Axis:** `axes/poi`
- **Rationale (cross-verification):** Previously determined false positive in KB; suppressed on re-scan. axis poi: WRITER from FILES reaches a maybe_unserialize store (key=_sf_filename, guard=NO-CAP)

**Suggested fix (diff):**

```diff

```

---

```
======================================
Round Summary

Target:          shared-files
Version:         1.7.70
Finding:         none
Status:          clean
Candidates:      0  FalsePositives(x-verified): 12
Root Cause:      -
Knowledge:       findings/ + failed/ shards updated
Next Step:       no candidates; move on
======================================
```
