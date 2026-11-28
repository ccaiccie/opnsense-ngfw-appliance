"""Tests never invoke nft or touch a real policy."""
import io
import json
import unittest
from contextlib import redirect_stdout

from .apply_adapter import Adapter, TABLE, nft_policy, receive_line, root_options, validate_policy

BASE = [{"interface": "labreview0", "source": "192.0.2.27/32"}]
CANDIDATE = [{"interface": "labreview0", "source": "2001:db8::12/128"}]


class FakeTimer:
    instances = []

    def __init__(self, seconds, fn):
        self.seconds = seconds
        self.fn = fn
        self.daemon = False

    def start(self):
        self.instances.append(self)


class Trial(unittest.TestCase):
    def setUp(self):
        FakeTimer.instances = []
        self.commands = []
        self.saved = []
        self.adapter = Adapter(("labreview0",), (18443,), BASE, self.run_fake, self.saved.append, timer=FakeTimer)

    def run_fake(self, script, check):
        self.commands.append((script, check))

    def test_atomic_batch_matches_only_managed_ingress(self):
        script = nft_policy(("labreview0",), (8744, 18443), BASE+CANDIDATE)
        self.assertIn(f"delete table inet {TABLE}", script)
        self.assertIn('iifname "labreview0" ip saddr 192.0.2.27/32 tcp dport { 8744, 18443 }', script)
        self.assertIn('iifname "labreview0" ip6 saddr 2001:db8::12/128', script)
        self.assertIn("udp sport 67 udp dport 68 accept", script)
        self.assertIn("nd-neighbor-advert", script)
        self.assertIn('forward iifname { "labreview0" } counter drop', script)
        self.assertIn('forward oifname { "labreview0" } counter drop', script)
        for forbidden in ("flush ruleset", "ct state established", "labmgmt0", "ngfw_review"):
            self.assertNotIn(forbidden, script)

    def test_auto_rollback_preserves_previous_confirmed(self):
        self.assertEqual([x[1] for x in self.commands], [True, False])
        state = self.adapter.dispatch({"op":"apply", "revision":7, "rules":CANDIDATE})
        self.assertEqual(state["state"], "pending")
        self.assertEqual(FakeTimer.instances[-1].seconds, 90)
        self.assertNotIn("192.0.2.27/32", self.commands[-1][0])
        stream = io.StringIO()
        with redirect_stdout(stream):
            FakeTimer.instances[-1].fn()
        event = json.loads(stream.getvalue())
        self.assertEqual((event["action"], event["result"], event["revision"], event["actor"]),
                         ("management.trial.rollback", "rolled_back", 7, "system"))
        self.assertEqual(self.adapter.status()["state"], "rolled-back")
        self.assertIn("192.0.2.27/32", self.commands[-1][0])
        self.assertFalse(self.saved)

    def test_confirm_uses_console_code_and_exact_revision(self):
        self.adapter.dispatch({"op":"apply", "revision":8, "rules":CANDIDATE})
        with self.assertRaises(ValueError):
            self.adapter.dispatch({"op":"issue-code"})
        with self.assertRaises(ValueError):
            self.adapter.dispatch({"op":"confirm", "revision":8, "code":"f"*24})
        code = self.adapter.dispatch({"op":"issue-code"}, rescue=True)["code"]
        with self.assertRaises(ValueError):
            self.adapter.dispatch({"op":"confirm", "revision":7, "code":code})
        self.assertEqual(self.adapter.dispatch({"op":"confirm", "revision":8, "code":code})["state"], "applied")
        self.assertEqual(self.saved, [(8, CANDIDATE)])
        before = len(self.commands)
        FakeTimer.instances[-1].fn()
        self.assertEqual(len(self.commands), before)

    def test_validation_failure_does_not_invoke_runner(self):
        before = len(self.commands)
        for rule in ({"interface":"labmgmt0","source":"192.0.2.1"}, {"interface":"labreview0","source":"0.0.0.0/0"},
                     {"interface":"labreview0","source":"fe80::1%labreview0"}, {"interface":"labreview0","source":"192.0.2.1","port":22}):
            with self.subTest(rule=rule), self.assertRaises(ValueError):
                self.adapter.dispatch({"op":"apply", "revision":1, "rules":[rule]})
        self.assertEqual(len(self.commands), before)
        with self.assertRaises(ValueError):
            receive_line(io.BytesIO(b'{"op":"status","op":"apply"}\n'))
        with self.assertRaises(ValueError):
            root_options(dict(client_uid=1000, socket_gid=1000, interfaces=["labmgmt0"], tcp_ports=[22], baseline=[]))

    def test_check_failure_never_attempts_apply(self):
        def reject(script, check):
            self.commands.append((script, check))
            if check:
                raise RuntimeError("test rejection")
        self.adapter.runner = reject
        with self.assertRaises(RuntimeError):
            self.adapter.dispatch({"op":"apply", "revision":9, "rules":CANDIDATE})
        self.assertEqual([x[1] for x in self.commands], [True, False, True])
        self.assertNotIn("pending_revision", self.adapter.status())

    def test_expired_confirm_and_manual_cancel(self):
        self.adapter.dispatch({"op":"apply", "revision":1, "rules":CANDIDATE})
        code = self.adapter.dispatch({"op":"issue-code"}, rescue=True)["code"]
        self.adapter.clock = lambda: self.adapter.pending["deadline"]+1
        with self.assertRaises(ValueError):
            self.adapter.dispatch({"op":"confirm", "revision":1, "code":code})
        with self.assertRaises(ValueError):
            self.adapter.dispatch({"op":"rollback", "revision":2})
        self.assertEqual(self.adapter.dispatch({"op":"rollback", "revision":1})["state"], "rolled-back")


if __name__ == "__main__":
    unittest.main()
