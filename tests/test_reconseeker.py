import unittest
from reconseeker.core import in_scope, check_subdomains, check_paths, make_report, SECURITY_HEADERS
class T(unittest.TestCase):
    def test_scope_exact(self): self.assertTrue(in_scope("example.com",["example.com"]))
    def test_scope_sub(self): self.assertTrue(in_scope("api.example.com",["example.com"]))
    def test_scope_refuse(self): self.assertFalse(in_scope("evil.com",["example.com"]))
    def test_scope_suffix_attack(self): self.assertFalse(in_scope("notexample.com",["example.com"]))
    def test_subs(self):
        fake=lambda h:["1.2.3.4"] if h.startswith("www.") else []
        found=check_subdomains("example.com",["www","nope"],resolver=fake)
        self.assertEqual(len(found),1)
    def test_paths(self):
        fake=lambda u:{"url":u,"status":200 if u.endswith("robots.txt") else 404}
        found=check_paths("https://example.com",["/robots.txt","/admin"],checker=fake)
        self.assertEqual(found,[{"path":"/robots.txt","status":200}])
    def test_report(self):
        r=make_report("example.com",{"ips":["1.2.3.4"],"subdomains":[],"ports":[443],
            "http":{"url":"https://example.com","status":200,"server":"nginx","missing_headers":["content-security-policy"]},"paths":[]})
        self.assertIn("AUTHORIZED USE ONLY",r); self.assertIn("443",r)
if __name__=="__main__": unittest.main()
