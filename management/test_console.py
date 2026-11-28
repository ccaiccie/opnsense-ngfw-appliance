import html
import http.client
import json
import re
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlencode

from .app import Console, Handler, derive
from .model import Candidates, Conflict, default_profile, parse_profile, validate_rule_rows


def representative_fields(revision=0):
    return dict(parent=str(revision), lan_network="10.77.10.0/24", pd_enabled="on", pd_hint="/56", pd_lans="0\n1",
                lan_default="allow", aliases="LAB=192.0.2.10", dns_block="test.invalid",
                ips_mode="ids", ips_interfaces="lan", proxy_mode="hostname-only", proxy_block="/uploads",
                zeek_if="ngfw-lan0", zeek_days="7", log_days="7", scrape_seconds="15", poll_seconds="300",
                flow_format="v9", flow_collector="10.77.10.2", flow_port="2055",
                note="Keep <console> recovery available", mgmt_interface=["labreview0","lan"],
                mgmt_source=["192.0.2.10","2001:db8::5"])


class Validation(unittest.TestCase):
    def test_access_rules(self):
        self.assertEqual(validate_rule_rows([("lan", "192.0.2.9"), ("wan", "192.0.2.9/32"), ("lan", "2001:db8:0::5")]),
                         [{"interface":"lan","source":"192.0.2.9/32"},{"interface":"wan","source":"192.0.2.9/32"},{"interface":"lan","source":"2001:db8::5/128"}])
        for rows in ([("lan","0.0.0.0/0")], [("lan","::/0")], [("", "192.0.2.9")], [("lan","192.0.2.9/24")],
                     [("lan","192.0.2.0/24"),("lan","192.0.2.9")], [("wan","::ffff:192.0.2.5")],
                     [("lan", "224.0.0.0/4")], [("*", "192.0.2.9")]):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                validate_rule_rows(rows)

    def test_pd_and_transit_are_independent(self):
        p = {x:v if isinstance(v,list) else [v] for x,v in representative_fields().items()}
        profile, errors = parse_profile(p)
        self.assertFalse(errors)
        self.assertEqual(profile["lan_default"], "allow")
        self.assertEqual(len(profile["management_rules"]), 2)
        p["pd_hint"] = ["64"]
        self.assertIn("pd_lans", dict(parse_profile(p)[1]))

    def test_compare_and_swap(self):
        with tempfile.TemporaryDirectory() as d:
            db = Candidates(Path(d)/"test.sqlite")
            self.assertEqual(db.save(0,default_profile(),"First"),1)
            with self.assertRaises(Conflict):
                db.save(0,default_profile(),"Stale")


class HTTP(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.directory = tempfile.TemporaryDirectory()
        cls.password = "integration test password, not a default"
        salt = bytes(range(16))
        app = Console(Path(cls.directory.name)/"test.sqlite", (salt, derive(cls.password,salt)))
        # Stub health only. All routing, auth, forms, and persistence are real HTTP.
        app.health = lambda: [{"name":"Test probe","state":"Not configured","detail":"Test fixture"}]
        cls.server = ThreadingHTTPServer(("127.0.0.1",0),Handler)
        cls.server.console = app
        cls.worker = threading.Thread(target=cls.server.serve_forever,daemon=True)
        cls.worker.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.worker.join(timeout=3)
        cls.directory.cleanup()

    def request(self, path, params=None, cookie="", host=None, origin=None):
        c=http.client.HTTPConnection("127.0.0.1",self.server.server_port,timeout=4)
        headers={}
        if cookie: headers["Cookie"]=cookie
        if host: headers["Host"]=host
        if origin: headers["Origin"]=origin
        if params is not None:
            headers["Content-Type"]="application/x-www-form-urlencoded"
        c.request("GET" if params is None else "POST",path,None if params is None else urlencode(params,doseq=True),headers)
        r=c.getresponse()
        response=(r.status,r.read().decode(),r.getheader("Set-Cookie"),r.getheader("Location"))
        c.close()
        return response

    @staticmethod
    def token(body):
        return html.unescape(re.search(r'name="csrf" value="([^"]+)"',body).group(1))

    def test_session_and_candidate_round_trip(self):
        self.assertEqual(self.request("/",host="wrong.example")[0],421)
        self.assertIn("Sign in",self.request("/export/0")[1])
        code,body,cookie,_=self.request("/")
        self.assertEqual(code,200)
        self.assertIn("HttpOnly",cookie)
        cookie=cookie.split(";")[0]
        self.assertEqual(self.request("/login",{"csrf":"bad","password":self.password},cookie)[0],403)
        self.assertEqual(self.request("/login",{"csrf":self.token(body),"password":self.password},cookie,origin="http://other.example")[0],403)
        code,_,logged,_=self.request("/login",{"csrf":self.token(body),"password":self.password},cookie)
        self.assertEqual(code,303)
        logged=logged.split(";")[0]
        self.assertNotEqual(cookie,logged)
        _,dash,_,_=self.request("/",cookie=logged)
        self.assertIn("Deny management",dash)
        payload=representative_fields()
        payload["csrf"]=self.token(dash)
        invalid = dict(payload, mgmt_source=["0.0.0.0/0","2001:db8::5"])
        self.assertEqual(self.request("/save",invalid,logged)[0],422)
        code,_,_,loc=self.request("/save",payload,logged)
        self.assertEqual((code,loc),(303,"/revision/1"))
        self.assertEqual(self.request("/save",payload,logged)[0],409)
        code,export,_,_=self.request("/export/1",cookie=logged)
        self.assertEqual(code,200)
        doc=json.loads(export)
        self.assertIs(doc["applied"],False)
        self.assertEqual(doc["profile"]["management_rules"][1]["source"],"2001:db8::5/128")
        self.assertEqual(doc["profile"]["lan_default"],"allow")
        self.assertNotIn("password",export)
        self.assertIn("&lt;console&gt;",self.request("/",cookie=logged)[1])
        code,_,_,loc=self.request("/restore",{"csrf":payload["csrf"],"source_revision":"0","parent":"1","note":"External review finished"},logged)
        self.assertEqual((code,loc),(303,"/revision/2"))
        self.assertEqual(json.loads(self.request("/export/2",cookie=logged)[1])["profile"]["management_rules"],[])
        self.assertEqual(self.request("/logout",{"csrf":payload["csrf"]},logged)[0],303)
        self.assertIn("Sign in",self.request("/",cookie=logged)[1])


if __name__=="__main__":
    unittest.main()
