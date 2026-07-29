#!/usr/bin/env python
"""Record the auxin-elements unauthenticated post_status-override finding (2026-07-29 round).

Root cause (read in source, then reproduced unauthenticated against the local lab):

  includes/elements/recent-posts-grid-carousel.php:945
      $args = wp_parse_args( $wp_query_args, $args );     <-- caller's array WINS

  The element builds $args with 'post_status' => 'publish' and then lets the
  request-supplied `wp_query_args` attribute override every key of it. Its five
  sibling elements (recent-posts-land-style / -masonry / -tiles / -timeline) call
  the SAME helper with the arguments the other way round -
  wp_parse_args( $args, $wp_query_args ) - so the hardcoded post_status survives
  there. Only recent-posts-grid-carousel.php:945 and recent-products.php:468 have
  the reversed order, which is what makes this a defect rather than a design.

Entry point: wp_ajax_nopriv_load_more_element -> auxels_ajax_handler_element_load_more()
(public/includes/frontend-ajax.php:8-122). Its only gate is
wp_verify_nonce($_POST['nonce'],'auxin_front_load_more'), and that nonce is printed
into the public page markup by auxin_get_widget_scafold() (general-functions.php:1375)
for logged-out visitors - protocol rule G-2: a nonce handed to every visitor is a CSRF
token, not authorization.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

PRIMARY = "c0e5054b070be1b8"      # auxin-elements public/includes/frontend-ajax.php:122
SECOND_BAC = "36c190bd6d5b8b7e"   # auxin-elements includes/elements/recent-products.php:644
SECOND_XSS = "3b281ff1bcc6470d"   # auxin-elements includes/elements/recent-products.php:640

EVIDENCE = (
    "engine3 dynamic, local Docker lab (WP + Phlox 2.17.20 + auxin-elements 2.17.21), "
    "NO cookies on any request. (1) Anonymous GET of an ordinary public page carrying the "
    "element returns the loadmore nonce in the inline ajax_data JSON "
    "(nonce=2063fb9321 in this run) - so the only gate is publicly readable. "
    "(2) POST /wp-admin/admin-ajax.php action=load_more_element&handler=aux_recent_posts"
    "&nonce=<public>&args[wp_query_args][post_status]=private returned HTTP 200 "
    "{'success':true} with the private post's title (RT-PRIVATE-SECRET-TITLE) AND body "
    "marker (RT_PRIVATE_BODY_MARKER_7391). Repeated with post_status=draft, pending, trash "
    "and 'any' - all leaked; post_status=any + wp_query_args[post_type]=any returned a "
    "72KB dump spanning every post type. "
    "(3) args[excerpt_len]=100000 lifts the 160-char excerpt cut, returning the FULL body "
    "of a long private post (recovered a planted 'aws_key=AKIAI44QH8DHBEXAMPLE' sitting "
    "~600 chars in). "
    "(4) wp_query_args[post__in][]=<id> targets one specific unpublished post; "
    "wp_query_args[s]=<keyword> searches unpublished content by keyword. "
    "NEGATIVE result recorded honestly: a password-protected post leaks its title only - "
    "its body did NOT come back."
)

ESCALATION = (
    "Escalation pass (protocol I-1). Step 2 (follow the primitive to its read sites) paid: "
    "because the override reaches WP_Query wholesale, meta_query is reachable too, which "
    "turns an unpublished-content leak into a blind read of ARBITRARY POST META. "
    "Measured in the lab: planted _rt_secret_api_key='sk-live-9F3Q' on a private post, then "
    "recovered it character by character, unauthenticated, with "
    "wp_query_args[meta_query][0][key]=_rt_secret_api_key&[value]=^<prefix>&[compare]=REGEXP "
    "- 411 requests, result 'sk-live-9f3q' (case folded by the column collation, so the "
    "oracle recovers the value case-insensitively). "
    "That is the concrete-impact bar Patchstack asks of BAC (reaching an API key), reached "
    "from an unauthenticated request. "
    "compare=LIKE does NOT work for prefix anchoring - WP_Meta_Query wraps and esc_like()s "
    "the value, so a literal '%' is escaped; REGEXP is the working operator. "
    "Tried and did NOT escalate further: (a) no write primitive exists - WP_Query is "
    "read-only and 'custom_wp_query' only lets you hand it a non-object, which fatals "
    "rather than executing anything; (b) password-protected post bodies stay protected "
    "(title only); (c) usermeta/password hashes are out of reach - meta_query is post meta "
    "only; (d) no SQLi - WP_Query prepares meta_query internally, the REGEXP value is "
    "parameterised. "
    "Same defect, second endpoint, NOT dynamically confirmed: recent-products.php:468 has "
    "the identical reversed wp_parse_args and is reachable from "
    "wp_ajax_nopriv_aux_the_recent_products, whose nonce ('auxin-security-nonce') is "
    "wp_localize_script'd to every visitor by the Phlox theme "
    "(auxin-content/include/class-auxin-frontend-assets.php:91). That file is only included "
    "when WooCommerce is active (includes/index.php:71), which the lab did not have - "
    "admin-ajax returned '0' (no handler) there, so it is reported as static-only."
)

DYN = {
    "engine": "engine3",
    "verdict": "confirmed",
    "method": "unauthenticated HTTP POST to admin-ajax.php (no cookies) + escalation/chain pass",
    "evidence": EVIDENCE,
    "escalation_attempted": ESCALATION,
    "cvss": (
        "Claimed (always true on any Phlox site that renders one load-more element): "
        "CVSS 3.1 AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N = 7.5 - unauthenticated read of all "
        "unpublished post content plus blind extraction of arbitrary post meta. "
        "Floor if a reviewer counts only the unpublished-post disclosure and rates it Low: "
        "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N = 5.3. "
        "No integrity/availability component is claimed: no write primitive was found."
    ),
    "root_cause": (
        "includes/elements/recent-posts-grid-carousel.php:945 "
        "wp_parse_args($wp_query_args, $args) puts the request-controlled array FIRST, so it "
        "overrides the hardcoded 'post_status' => 'publish' set at :928. The five sibling "
        "elements use wp_parse_args($args, $wp_query_args) and are not affected."
    ),
    "patch": (
        "Swap the operands to wp_parse_args($args, $wp_query_args) as the sibling elements "
        "already do, or intersect $wp_query_args against an allowlist that excludes "
        "post_status/post_type/meta_query/post__in before merging. Same change at "
        "includes/elements/recent-products.php:468. A capability check is not the right fix "
        "here - the endpoint is meant to be public; the query args are what must be bounded."
    ),
    "endpoints": [
        "wp_ajax_nopriv_load_more_element (handler=aux_recent_posts) - confirmed",
        "wp_ajax_nopriv_aux_the_recent_products - same defect, requires WooCommerce, static only",
    ],
}

SECOND_NOTE = {
    "engine": "engine3",
    "verdict": "unreached",
    "method": "escalation/chain pass - same defect, second endpoint",
    "evidence": (
        "recent-products.php:468 carries the identical reversed wp_parse_args($wp_query_args, $args) "
        "and is reachable unauthenticated via wp_ajax_nopriv_aux_the_recent_products, whose nonce is "
        "localised to every visitor by the Phlox theme. NOT reproduced in the lab: includes/index.php:71 "
        "only includes this file when WooCommerce is active, and admin-ajax returned '0' (unregistered "
        "action) without it. Static-only; grouped with the primary finding as one defect (protocol F-2)."
    ),
    "escalation_attempted": (
        "Covered by the primary finding's escalation pass; not separately escalated because the endpoint "
        "could not be reached in this lab configuration."
    ),
}


def main() -> int:
    print("primary  :", kb.apply_dynamic(PRIMARY, DYN))
    print("2nd BAC  :", kb.apply_dynamic(SECOND_BAC, SECOND_NOTE))
    print("2nd echo :", kb.apply_dynamic(SECOND_XSS, dict(
        SECOND_NOTE,
        evidence=("echo auxin_widget_the_recent_products_callback($args) at recent-products.php:640 is the "
                  "output side of the same defect (the element markup is what carries the leaked posts back "
                  "to the caller), not an independent XSS: the callback escapes its own output with "
                  "wp_kses_post/esc_html. Recorded here so the pair is not re-triaged as two bugs."),
    )))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
