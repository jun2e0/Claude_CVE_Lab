import requests, re
BASE="http://localhost:8080"
s=requests.Session()
s.post(BASE+"/wp-login.php", data={"log":"admin","pwd":"research_admin_pw","wp-submit":"Log In","testcookie":"1"}, cookies={"wordpress_test_cookie":"WP Cookie check"}, allow_redirects=True)
assert any(c.name.startswith("wordpress_logged_in_") for c in s.cookies), "admin login failed"
# open helper (seeds + redirects)
s.get(BASE+"/?rt_revisionary_verify=1", allow_redirects=True)
# fire attack
s.get(BASE+"/?rt_revisionary_verify=1&do=attack", allow_redirects=True)
# read result page
r=s.get(BASE+"/?rt_revisionary_verify=1", allow_redirects=True)
verdict = "RED/leaked" if "🔴 유출됨" in r.text else ("GREEN/safe" if "🟢 안전" in r.text else "?")
marker = "TOPSECRET_MARKER_9f3a2b" in r.text
print("helper verdict:", verdict)
print("marker present on result page:", marker)
