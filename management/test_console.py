import html
import http.client
import io
import json
import re
import secrets
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlencode

from .app import Console, Handler, derive, migrate_verifier, portal_url, protect, read_verifier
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
    def test_portal_validation(self):
        for href in ("https://grafana.example.test:443/d/lab", "https://[2001:db8::4]/"):
            self.assertEqual(portal_url(href),href)
        for href in ("javascript:alert(1)", "http://example.test/", "https://a:b@example.test/", "https://example.test/?secret=abc",
                     "https://example.test/%2e%2e/", "https://example.test:65536/", "https://example.test/ a", "//example.test"):
            with self.subTest(href=href), self.assertRaises(ValueError):
                portal_url(href)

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
        cls.password = secrets.token_urlsafe(32)
        salt = bytes(range(16))
        app = Console(Path(cls.directory.name)/"test.sqlite", (salt, derive(cls.password,salt)), username="admin",
                      portals={"opnsense":"https://firewall.example.test/", "grafana":"https://grafana.example.test/d/lab"})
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
        stream = io.StringIO()
        with redirect_stdout(stream):
            self.session_and_candidate_round_trip()
        events = [json.loads(line) for line in stream.getvalue().splitlines()]
        self.assertEqual([(e["action"], e["result"], e["revision"]) for e in events],
                         [("candidate.save","draft",1), ("candidate.restore","draft",2),
                          ("management.trial.start","pending",1), ("management.trial.confirm","applied",1),
                          ("management.trial.rollback","rolled_back",1)])
        for event in events:
            self.assertEqual(set(event), {"schema", "timestamp", "action", "result", "revision", "actor"})
            self.assertEqual(event["schema"], "ngfw-management-audit.v1")
            self.assertRegex(event["timestamp"], r"^\d{4}-\d\d-\d\dT.*Z$")
            self.assertEqual(event["actor"], "admin")

    def session_and_candidate_round_trip(self):
        self.assertEqual(self.request("/",host="wrong.example")[0],421)
        self.assertIn("Sign in",self.request("/export/0")[1])
        self.assertIn("Sign in",self.request("/telemetry")[1])
        code,body,cookie,_=self.request("/")
        self.assertEqual(code,200)
        self.assertIn("HttpOnly",cookie)
        cookie=cookie.split(";")[0]
        self.assertEqual(self.request("/login",{"csrf":"bad","password":self.password},cookie)[0],403)
        self.assertEqual(self.request("/login",{"csrf":self.token(body),"password":self.password},cookie,origin="http://other.example")[0],403)
        bad,body,fresh,_=self.request("/login",{"csrf":self.token(body),"username":"wrong","password":self.password},cookie)
        self.assertEqual(bad,401)
        self.assertIn("Incorrect username or password",body)
        cookie=fresh.split(";")[0]
        code,_,logged,_=self.request("/login",{"csrf":self.token(body),"username":"admin","password":self.password},cookie)
        self.assertEqual(code,303)
        logged=logged.split(";")[0]
        self.assertNotEqual(cookie,logged)
        _,dash,_,_=self.request("/",cookie=logged)
        self.assertIn("Deny management",dash)
        self.assertIn("https://grafana.example.test/d/lab",dash)
        self.assertIn("https://firewall.example.test/",dash)
        self.assertIn("SNMP polling is not verified",dash)
        self.assertIn("https://firewall.example.test/ui/diagnostics/firewall/log",dash)
        self.assertIn("Inline charts disabled",self.request("/telemetry",cookie=logged)[1])
        self.server.console.telemetry=True
        try:
            with patch("management.app.snapshot", return_value=(3600,{"LAN receive":{3600:42}},
                                                                 {"opnsense/filterlog":{3600:9}})) as read:
                for _ in range(2):
                    status, page, _, _ = self.request("/telemetry",cookie=logged)
                    self.assertEqual(status,200)
                    self.assertIn("https://grafana.example.test/d/ngfw-policy-threats",page)
                    self.assertIn("42.0 bit/s",page)
                    self.assertIn("9.0 records / 5 min",page)
                    self.assertIn("<svg",page)
                    self.assertIn("Collector query unavailable",page)
                read.assert_called_once()
        finally:
            self.server.console.telemetry=False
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
        app = self.server.console
        app.adapter_socket = "test-only"
        action_data = {"csrf":payload["csrf"], "revision":"1", "ack":"on", "code":"CONFIRMATION_SECRET"}
        try:
            with patch("management.app.rpc", side_effect=[ValueError("rejected"), OSError("status unavailable"),
                       {"state":"pending","pending_revision":1},
                       {"state":"applied","confirmed_revision":1}, {"state":"rolled-back"}]):
                self.assertEqual(self.request("/apply-access", action_data, logged)[0],422)
                for endpoint in ("/apply-access", "/confirm-access", "/rollback-access"):
                    self.assertEqual(self.request(endpoint, action_data, logged)[0],303)
        finally:
            app.adapter_socket = None
        self.assertEqual(self.request("/logout",{"csrf":payload["csrf"]},logged)[0],303)
        self.assertIn("Sign in",self.request("/",cookie=logged)[1])

    def test_login_form_stays_valid_across_tabs_and_recovers_missing_cookie(self):
        _, first, initial, _ = self.request("/")
        initial = initial.split(";")[0]
        _, second, cookie, _ = self.request("/telemetry", cookie=initial)
        self.assertEqual(cookie.split(";")[0], initial)
        self.assertEqual(self.token(first), self.token(second))
        payload = {"csrf": self.token(first), "username": "admin", "password": self.password}
        with patch.object(self.server.console, "verify") as verify:
            status, recovery, cookie, _ = self.request("/login", payload)
            self.assertEqual(status, 403)
            self.assertIn("This form is out of date.", recovery)
            self.assertNotIn(self.password, recovery)
            verify.assert_not_called()
        payload["csrf"] = self.token(recovery)
        self.assertEqual(self.request("/login", payload, cookie.split(";")[0])[0], 303)

    def test_legacy_migration_rotation_and_restart(self):
        d=Path(self.directory.name)
        verifier_path=d/"password-verifier.json"
        salt=bytes(range(16))
        digest=derive(self.password,salt)
        protect(verifier_path,{"salt":salt.hex(),"verifier":digest.hex()})
        with self.assertRaisesRegex(ValueError,"migrate-verifier"):
            read_verifier(verifier_path)
        migrate_verifier(verifier_path,"admin")
        data=read_verifier(verifier_path)
        self.assertEqual(data["salt"],salt.hex())
        self.assertEqual(data["verifier"],digest.hex())
        self.assertTrue(data["must_change_password"])
        with self.assertRaises(ValueError):
            migrate_verifier(verifier_path,"different")
        def connect():
            data=read_verifier(verifier_path)
            app=Console(d/"rotate.sqlite",(bytes.fromhex(data["salt"]),bytes.fromhex(data["verifier"])),
                        username=data["username"],auth_path=verifier_path,must_change_password=data["must_change_password"])
            app.health=lambda:[]
            self.server.console=app
        old_app=self.server.console
        try:
            connect()
            def login(password):
                _,page,c,_=self.request("/")
                return self.request("/login",{"csrf":self.token(page),"username":"admin","password":password},c.split(";")[0])
            status,_,cookie,_=login(self.password)
            self.assertEqual(status,303)
            token=cookie.split(";")[0]
            _,page,_,_=self.request("/",cookie=token)
            self.assertIn("Change your password",page)
            self.assertNotIn("Live management access",page)
            self.assertEqual(self.request("/export/0",cookie=token)[0],403)
            self.assertEqual(self.request("/telemetry",cookie=token)[0],403)
            self.assertEqual(self.request("/apply-access",{"csrf":self.token(page)},token)[0],403)
            status, recovery, _, _ = self.request("/change-password",{"csrf":"invalid"},token)
            self.assertEqual(status,403)
            self.assertIn("This form is out of date.", recovery)
            self.assertIn('action="/change-password"', recovery)
            self.assertTrue(read_verifier(verifier_path)["must_change_password"])
            csrf=self.token(page)
            self.assertEqual(self.request("/change-password",{"csrf":csrf,"new_password":"short","repeat_password":"short"},token)[0],422)
            self.assertEqual(self.request("/change-password",{"csrf":csrf,"new_password":self.password,"repeat_password":self.password},token)[0],422)
            new=secrets.token_urlsafe(32)
            self.assertEqual(self.request("/change-password",{"csrf":csrf,"new_password":new,"repeat_password":new[::-1]},token)[0],422)
            stream = io.StringIO()
            with redirect_stdout(stream):
                self.assertEqual(self.request("/change-password",{"csrf":csrf,"new_password":new,"repeat_password":new},token)[0],303)
            event = json.loads(stream.getvalue())
            self.assertEqual((event["action"], event["result"], event["revision"], event["actor"]),
                             ("auth.password.rotate", "changed", None, "admin"))
            self.assertNotIn(new, stream.getvalue())
            self.assertIn("Sign in",self.request("/",cookie=token)[1])
            connect()
            self.assertFalse(read_verifier(verifier_path)["must_change_password"])
            self.assertEqual(login(self.password)[0],401)
            status,_,cookie,_=login(new)
            self.assertEqual(status,303)
            self.assertIn("Live management access",self.request("/",cookie=cookie.split(";")[0])[1])
        finally:
            self.server.console=old_app


if __name__=="__main__":
    unittest.main()
