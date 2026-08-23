# wp-dummy-content-generator v4.0.0 — CANDIDATE (medium)
## FINDING 1 (HIGH confidence): missing-authz + CSRF via redirect-without-exit
CLASS: Broken Access Control / CSRF -> content deletion
Root cause: failure branch does wp_redirect() but NO exit -> falls through into deletion.
Guard `if(!current_user_can('manage_options')||!wp_verify_nonce($request['nonce'],..))` is
a no-op for subscriber (enters block, redirects, keeps running).
Entry points (admin_post_, authed, no nopriv; reads $_REQUEST so GET works, no nonce):
 - includes/functions-users.php:96 deleteusers (guard :98, redirect :99, deletes :101-108)
 - includes/functions-products.php:149 deleteproducts (guard :151, redirect :152, del :154)
 - includes/functions-thumbnails.php:49 deletethumbnails (guard :51, redirect :52, del :54)
Contrast: functions-posts.php:245 deleteposts HAS exit; :251/:259 (one-fixed-three-missed).
Impact: subscriber or CSRF'd-admin deletes plugin-generated dummy users/products/thumbnails
 (scoped by plugin meta). Data loss/availability, bounded -> ~CVSS 5.x. Patch: add exit; after redirect.
STATUS: hold for dynamic confirmation (engine3).
## xss=6 flags: FALSE POSITIVES (stored WP/Faker data in list partials, not reflected; gen is manage_options+nonce)
## Cleared: all wp_ajax_* gen/delete correctly cap+nonce+die; no SQLi/POI/RCE/nopriv; file ops hardcoded path.
