#!/usr/bin/env python
"""Second chaining pass on the auxin-elements post_status finding (2026-07-29).

The user asked "체이닝 할만한건 없어?" after the first pass. Everything below was MEASURED
against the local lab, not reasoned (protocol I-2c) — including the negative results.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from rt import kb  # noqa: E402

PRIMARY = "c0e5054b070be1b8"

SECOND_PASS = {
    "engine": "engine3",
    "verdict": "confirmed",
    "method": "escalation/chain pass #2 (unauthenticated, no cookies)",
    "evidence": (
        "PASSWORD ORACLE (new, confirmed). WP_Query's own 'post_password' arg is reachable through the "
        "same override, and it is an exact-match filter. Measured against a post whose password is "
        "'sesame': wp_query_args[post_password]=wrongpw returns a 44-byte "
        "{'success':false} 'No data received', wp_query_args[post_password]=sesame returns the post "
        "(5038 bytes). That is a clean, unauthenticated, unrate-limited binary oracle for the password "
        "of any password-protected post — one request per guess. wp_query_args[has_password]=1 "
        "additionally enumerates which posts are protected. Chain: recover the password with the "
        "oracle, then read the content through the normal front-end form. "
        "NEGATIVE, recorded: even with the correct password supplied to the endpoint, the BODY is not "
        "rendered in the AJAX response (post_password_required() still applies in the excerpt path) — "
        "the oracle recovers the secret, it does not bypass the gate directly.\n"
        "USER ENUMERATION (new, confirmed). wp_query_args[author]=<id> and [author_name]=<slug> both "
        "work. The rendered markup for a private post owned by another user returned that user's "
        "DISPLAY NAME ('RT Secret Editor') and their LOGIN/nicename ('rt_secret_editor') in the author "
        "link — i.e. the endpoint hands an unauthenticated attacker valid usernames, which is the "
        "precursor to credential stuffing, and [author_name] doubles as a username-existence oracle.\n"
        "UNPUBLISHED MEDIA (new, confirmed). wp_query_args[post_type]=attachment + [post_status]=inherit "
        "returned an attachment that is not linked from anywhere ('RT-PRIVATE-ATTACHMENT'). Titles and "
        "permalinks come back; the raw file URL (guid) was not observed in the markup.\n"
        "WIDGET_INFO VARIABLE OVERWRITE (new, confirmed but LOW). auxin_get_widget_scafold() runs "
        "extract($atts['widget_info']) on request data (general-functions.php:1311). Measured: "
        "args[widget_info][result][widget_footer]=RT_WI_FTR is echoed back in the response, so the "
        "overwrite is real. It is NOT XSS: the value goes through wp_kses_post(), and a "
        "<script>alert(1)</script> payload was stripped (measured, not assumed). HTML injection only."
    ),
    "escalation_attempted": (
        "Pass #2 result: the score does NOT move for THIS defect (still C:H/I:N/A:N = 7.5) but the "
        "exploitation story gets materially worse — password-protected posts are now recoverable via an "
        "oracle rather than merely title-leaked, valid usernames come out, and unpublished media is "
        "enumerable. "
        "The bigger prize found by pass #2 is a SEPARATE defect in the same handler and is filed "
        "separately: unauthenticated local file inclusion via the unvalidated 'extra_template_path' "
        "attribute (recent-posts-grid-carousel.php:1116), confirmed executing planted PHP as uid=33 — "
        "see finding 251d977e8bd5592c, which the same pass established is an INCOMPLETE FIX of "
        "CVE-2023-37888. "
        "Still NOT achievable after pass #2, measured: no write primitive through WP_Query; the "
        "password-protected BODY is not returned even with the right password; usermeta and password "
        "hashes remain out of reach (meta_query is post meta only); the widget_info extract() overwrite "
        "is kses-filtered so it yields HTML injection, not JS."
    ),
}


def main() -> int:
    print("primary escalation pass #2:", kb.apply_dynamic(PRIMARY, SECOND_PASS))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
