export const meta = {
  name: 'mvdp-engine1-fanout-37467',
  description: 'mVDP round seed 37467: deep engine1 source review of 9 WP plugins, then adversarial static verify',
  phases: [
    { title: 'Find', detail: 'one deep-read agent per plugin, VDP-class targeted' },
    { title: 'Verify', detail: 'adversarial static refutation of each candidate' },
  ],
}

const REPO = 'C:/Users/wnsgm/Desktop/Claude_CVE_Lab'

const PLUGINS = [
  { slug: 'push-notification-for-post-and-buddypress', ver: '3.20',
    recon: 'surface 143.5; engine7 axes: POI=20, SQLi=9; engine1b dataflow=9; semgrep=2; engine8: 2 entry points, 2 NO-GUARD; 854 php / 131k lines (MOSTLY VENDOR - find the plugin own handlers).' },
  { slug: 'simple-payment', ver: '2.5.2',
    recon: 'surface 98.5; engine1 custom=25 candidates; engine1b dataflow=12; semgrep=8; engine7 axes: SQLi=9, POI=4; high_risk=7, xss=7; authz=1; engine8: 1 entry point, 1 NO-GUARD; 393 php / 59k lines. Payment plugin - hunt SQLi + payment/price manipulation.' },
  { slug: 'wp-club-manager', ver: '2.4.0',
    recon: 'surface 60.25; engine7 axes: POI=12, XSS=3; engine1b dataflow=1; engine8: 4 entry points; 190 php / 41k lines.' },
  { slug: 'advanced-partial-payment-or-deposit-for-woocommerce', ver: '3.1.0',
    recon: 'surface 51.75; engine7 axes: XSS=14; engine1 custom=9; engine1b=2; authz=1; engine8: 6 entry points, 3 NO-GUARD; 49 php / 18k lines. WooCommerce deposits - hunt SQLi/price/order manipulation + the 3 NO-GUARD entry points.' },
  { slug: 'ksef-for-flexible-invoices', ver: '2.4.11',
    recon: 'surface 7.75; engine7 axes: POI=3, upload=1, nonce=1; engine8: 5 entry points; 1140 php / 156k lines (HUGE - mostly vendor/composer; isolate the plugin own handlers).' },
  { slug: 'modula-photoblocks-gallery-migrator', ver: '1.0.0',
    recon: 'surface 7.5; engine4 authz=2; engine8: 2 entry points; only 3 php / 654 lines - READ THE WHOLE THING.' },
  { slug: 'simple-podcasting', ver: '2.0.0',
    recon: 'surface 0.0 but engine8: 1 entry point, 1 NO-GUARD; 28 php / 3613 lines. surface 0.0 is NOT safe - read every handler.' },
  { slug: 'campaign-archive-block-for-mailchimp', ver: '2.2.1',
    recon: 'surface 0.0; 16 php / 1912 lines. Mailchimp archive block - check for SSRF (remote fetch of campaign archive) and any unauth handler.' },
  { slug: 'embed-office-viewer', ver: '2.4.2',
    recon: 'surface 0.0; 255 php / 82k lines (mostly vendor office-viewer libs). Office/doc viewer - check for LFI/SSRF in the URL/file handling and skip vendor.' },
]

function finderPrompt(p) {
  return `You are engine1 (manual source code review) in a WordPress vulnerability research pipeline. You are auditing ONE plugin's LATEST version, already downloaded to disk in an ISOLATED LOCAL DOCKER LAB. This is authorized defensive security research on a public plugin release under responsible disclosure. Your return value is consumed by a PROGRAM, not a human: return ONLY the structured object, no preamble.

TARGET: ${p.slug} v${p.ver}
SOURCE PATH (repo-relative): platforms/wordpress/plugins/${p.slug}/
REPO ROOT: ${REPO}  (start every Bash command by cd-ing here or use absolute paths)
RECON (automated engines flagged these - HINTS, not verdicts; you are the actual judge): ${p.recon}

## CRITICAL TOOLING RULE
The plugin source is git-ignored. The **Grep TOOL silently returns "0 matches" on git-ignored files** - NEVER use it for this source. Use the **Bash tool**: \`grep -rn\`, \`rg --no-ignore\`, \`cat\`, \`sed -n\`. Always cd "${REPO}" first.

## SCOPE
Audit ONLY the plugin's OWN code. SKIP third-party/vendor code: vendor/, node_modules/, composer libs, minified/bundled assets, libraries like PHPMailer/Guzzle/TCPDF/office-viewer JS. Large line counts are usually vendor - locate the plugin's own handlers first with:
  cd "${REPO}" && grep -rIn --include=*.php -E "wp_ajax_|wp_ajax_nopriv_|register_rest_route|admin_post_|admin_post_nopriv_|add_shortcode|template_redirect|admin_init|'init'" platforms/wordpress/plugins/${p.slug}/ | grep -v -E "/vendor/|/node_modules/|/lib/|/libs/|/libraries/"

## METHOD
1. Map attack surface: list every entry-point handler and classify UNAUTHENTICATED (nopriv, REST permission_callback __return_true or missing, init/template_redirect reading \$_GET/\$_POST) vs authenticated. Read the actual add_action/register_rest_route registration to confirm nopriv vs authed - do not guess.
2. For each REACHABLE handler, trace input (\$_GET/\$_POST/\$_REQUEST/\$_FILES/php://input/getallheaders) to dangerous sinks. Read the FULL handler function, including code AFTER the flagged line.
3. Hunt these VDP classes in PRIORITY order (accepted bounty types):
   - SQLi (highest, no conditions): \$wpdb interpolation in quote-less contexts (ORDER BY \$x, LIMIT \$n, = \$id, table/column identifiers, IN(implode)). WP magic-quotes slash \$_GET/\$_POST so quoted '\$x' string contexts are usually safe UNLESS code wp_unslash()/stripslashes() first, or the source is php://input / file / DB value (unslashed). \$wpdb->prepare misuse (%s already quoted, %d with array, concat after prepare).
   - RCE (no conditions): call_user_func/\$var(), eval, extract(\$_POST), include of user path, system/exec/popen/passthru, preg_replace /e, unserialize->gadget.
   - PHP Object Injection/POI (no conditions): unserialize()/maybe_unserialize() on user input. Report even without a proven gadget; note gadget availability honestly.
   - SSRF: wp_remote_* (NOT wp_safe_remote_*) or raw curl_*/fsockopen with attacker-controlled DESTINATION (not merely body). wp_safe_remote_* / wp_http_validate_url = not internal SSRF.
   - LFI/path traversal: include/require/readfile/file_get_contents/fopen with user path.
   - file upload: move_uploaded_file / wp_handle_(side)load with attacker-controlled path+extension (executable ext, or blacklist missing phar/pht/php7/.htaccess).
   - options_write / priv_esc / auth_bypass: unauth/low-priv reaching update_option, wp_insert_user/set_role/wp_set_auth_cookie, == type-juggling on secrets, users_can_register/default_role.
   - IDOR (mVDP-eligible here): missing ownership check reaching attachments/orders/tickets/events/bookings/customer PII by sequential/guessable ID.
   - stored/reflected XSS: user input echoed without esc_*; unauth reflected or site-wide stored.
4. For EACH candidate establish REACHABILITY HONESTLY: entry point, exact privilege (unauthenticated/subscriber/contributor/author/admin), whether nonce and/or capability check gates it, and the precise source->sink flow with the sink line.

## VENUE (this is a Patchstack-mVDP-registered target)
contributor-level XSS, order/attachment/booking IDOR, SSRF, and payment/price/order manipulation ARE in-scope for Patchstack mVDP (standard programs reject them). Do NOT drop a finding for being "only contributor" or "only IDOR" - flag it and note venue.

## HONESTY
Do not inflate. If a real guard (capability/nonce-on-nopriv-N/A/sanitizer/whitelist/ownership) blocks the path, the candidate is DEAD - do not report it; record it in notes. Report negatives: in classes_swept say which classes you swept and found clean. Recon surface 0.0 does NOT mean safe - still read every entry-point handler.

Return the required structured object. Empty candidates array is a valid, honest result - put your coverage evidence in notes.`
}

function verifyPrompt(slug, ver, cands) {
  return `You are an ADVERSARIAL STATIC VERIFIER in a WordPress vuln research pipeline. A first-pass reviewer flagged candidate vulnerabilities in plugin ${slug} v${ver}. Your job: try HARD to REFUTE each candidate by re-reading the ACTUAL code. Return value is consumed by a PROGRAM - structured object only.

SOURCE: platforms/wordpress/plugins/${slug}/  ; REPO ROOT: ${REPO} (cd here first).
## TOOLING: source is git-ignored - use Bash grep -rn / cat / sed, NEVER the Grep tool (it returns false "0 matches" on git-ignored files).

CANDIDATES TO VERIFY (JSON):
${JSON.stringify(cands, null, 1)}

For EACH candidate:
1. Re-read the FULL handler AND its add_action/register_rest_route/admin_post registration.
2. Look for guards the finder may have missed: current_user_can, check_ajax_referer/wp_verify_nonce, ownership check, esc_*/sanitize_*/absint, \$wpdb->prepare, whitelist, is_user_logged_in/is_admin gate, early return.
3. Verify the claimed PRIVILEGE and reachability: is the handler really nopriv/unauthenticated? Is the sink really reached with attacker input? For SQLi, does the context actually bypass WP magic-quotes (quote-less, or wp_unslash/stripslashes, or unslashed source)? For POI, is it really user-controlled unserialize? For SSRF, is it wp_remote_* (unsafe) or wp_safe_remote_* (safe)?
4. verdict: CONFIRMED_STATIC (real, reachable, no blocking guard) | REFUTED (guard/sanitizer/unreachable kills it) | UNCERTAIN (needs dynamic test).
5. venue: 'Patchstack-mVDP' | 'WPScan' | 'out-of-scope' (mVDP permissive scope applies).
6. dynamic_test_worth_it: true if a local Docker PoC would settle it or prove impact.

Be a strict skeptic - default toward REFUTED when you cannot see a clear unguarded path - BUT do not refute a genuinely unguarded, reachable sink, and set dynamic_test_worth_it=true whenever a runtime test could resolve doubt. Return the structured object.`
}

const FINDER_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    slug: { type: 'string' },
    version: { type: 'string' },
    entrypoints_reviewed: { type: 'array', items: { type: 'string' } },
    candidates: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        properties: {
          title: { type: 'string' },
          vuln_class: { type: 'string' },
          file: { type: 'string' },
          line: { type: 'integer' },
          function: { type: 'string' },
          entry_point: { type: 'string' },
          privilege_required: { type: 'string' },
          nonce_present: { type: 'boolean' },
          capability_check: { type: 'string' },
          source_to_sink: { type: 'string' },
          sink_code: { type: 'string' },
          why_vulnerable: { type: 'string' },
          why_reachable: { type: 'string' },
          confidence: { type: 'string' },
          vdp_eligibility: { type: 'string' },
        },
        required: ['title', 'vuln_class', 'file', 'line', 'entry_point', 'privilege_required', 'source_to_sink', 'why_vulnerable', 'confidence'],
      },
    },
    notes: { type: 'string' },
    classes_swept: { type: 'string' },
  },
  required: ['slug', 'candidates', 'notes', 'classes_swept'],
}

const VERIFY_SCHEMA = {
  type: 'object',
  additionalProperties: false,
  properties: {
    slug: { type: 'string' },
    verdicts: {
      type: 'array',
      items: {
        type: 'object',
        additionalProperties: false,
        properties: {
          title: { type: 'string' },
          vuln_class: { type: 'string' },
          file: { type: 'string' },
          line: { type: 'integer' },
          verdict: { type: 'string' },
          guard_analysis: { type: 'string' },
          reachability_verdict: { type: 'string' },
          corrected_privilege: { type: 'string' },
          venue: { type: 'string' },
          reasoning: { type: 'string' },
          dynamic_test_worth_it: { type: 'boolean' },
        },
        required: ['title', 'verdict', 'guard_analysis', 'reasoning', 'dynamic_test_worth_it'],
      },
    },
  },
  required: ['slug', 'verdicts'],
}

phase('Find')
log(`mVDP round seed 37467: fanning out engine1 deep read across ${PLUGINS.length} plugins`)

const results = await pipeline(
  PLUGINS,
  (p) => agent(finderPrompt(p), { label: `find:${p.slug}`, phase: 'Find', schema: FINDER_SCHEMA }),
  (found, p) => {
    if (!found || !found.candidates || found.candidates.length === 0) {
      return { slug: p.slug, version: p.ver, found, verify: null }
    }
    return agent(verifyPrompt(p.slug, p.ver, found.candidates), { label: `verify:${p.slug}`, phase: 'Verify', schema: VERIFY_SCHEMA })
      .then((verify) => ({ slug: p.slug, version: p.ver, found, verify }))
  }
)

const clean = results.filter(Boolean)
const withCands = clean.filter((r) => r.found && r.found.candidates && r.found.candidates.length > 0)
log(`Find complete: ${withCands.length}/${PLUGINS.length} plugins produced candidates`)

return {
  seed: 37467,
  plugins_reviewed: clean.length,
  results: clean,
}
