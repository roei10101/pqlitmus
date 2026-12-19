"""Tests for checks/controls.py (known-answer controls of the TLS clients)."""

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))
import controls  # noqa: E402
import pqassay  # noqa: E402


def probe(group=None, ok=True, errors=()):
    p = pqassay.Probe(peer="reference", peer_args=[])
    p.handshake_ok, p.group, p.errors = ok, group if ok else None, list(errors)
    return p


class PlanTest(unittest.TestCase):
    def test_every_client_meets_both_servers(self):
        plan = controls.expected_answers(pqassay.SERVER_PEER_PROFILES)
        per_server = 3 + len(pqassay.SERVER_PEER_PROFILES)
        self.assertEqual(len(plan), 2 * per_server)
        expected = {(label, server): answer for label, server, _, answer in plan}
        only_hybrid = "OpenSSL 3.5 client offering only X25519MLKEM768"
        self.assertEqual(expected[(only_hybrid, "migrated")], "hybrid")
        # The control that proves a broken server is caught.
        self.assertEqual(expected[(only_hybrid, "classical")], "no handshake")
        for prof in pqassay.SERVER_PEER_PROFILES:
            self.assertEqual(expected[(prof.label, "migrated")], prof.expects)
            self.assertEqual(expected[(prof.label, "classical")], "classical")

    def test_control_servers(self):
        self.assertTrue(controls.CONTROL_SERVERS["migrated"].startswith(
            f"{pqassay.HYBRID_GROUP} / "))
        self.assertNotIn("MLKEM", controls.CONTROL_SERVERS["classical"])


class AnswerTest(unittest.TestCase):
    def test_answers(self):
        def answer(p):
            return controls.Control("c", "migrated", "hybrid", p).answer
        self.assertEqual(answer(probe(pqassay.HYBRID_GROUP)), "hybrid")
        self.assertEqual(answer(probe("X25519")), "classical")
        self.assertEqual(answer(probe(ok=False)), "no handshake")
        self.assertEqual(answer(probe("SecP384r1MLKEM1024")),
                         "another post-quantum group (SecP384r1MLKEM1024)")
        self.assertEqual(answer(probe(None)), "unknown group")


class EvaluateTest(unittest.TestCase):
    def test_all_right_passes(self):
        good = [controls.Control("a", "migrated", "hybrid", probe(pqassay.HYBRID_GROUP)),
                controls.Control("b", "classical", "no handshake", probe(ok=False))]
        controls.evaluate(good)
        self.assertTrue(controls.summary(good).startswith("2 of 2 control handshakes"))

    def test_wrong_answer_makes_the_run_inconclusive(self):
        # A client that reports the hybrid group against a classical-only
        # server would let a broken application pass: stop the run.
        lying = controls.Control("Go client", "classical", "classical",
                                 probe(pqassay.HYBRID_GROUP))
        broken = controls.Control("Java 21 client", "migrated", "classical",
                                  probe(ok=False, errors=["connection reset"]))
        fine = controls.Control("OpenSSL", "migrated", "hybrid", probe(pqassay.HYBRID_GROUP))
        with self.assertRaises(controls.ControlError) as ctx:
            controls.evaluate([lying, broken, fine])
        message = str(ctx.exception)
        self.assertEqual(ctx.exception.kind, "inconclusive")
        self.assertIsInstance(ctx.exception, pqassay.InfraError)
        self.assertIn("2 of 3 known-answer control handshakes", message)
        self.assertIn("Go client, against the classical control server: expected classical, "
                      "got hybrid", message)
        self.assertIn("got no handshake (connection reset)", message)
        self.assertNotIn("OpenSSL", message.split("(inconclusive):")[1])


class ReportTest(unittest.TestCase):
    def test_inconclusive_run_is_reported_as_such(self):
        import io
        import json
        import tempfile
        import unittest.mock
        error = controls.ControlError("1 of 28 known-answer control handshakes gave the "
                                      "wrong answer")
        with tempfile.TemporaryDirectory() as d, \
                unittest.mock.patch.object(pqassay, "run_checks", side_effect=error), \
                unittest.mock.patch.object(pqassay, "check_docker"), \
                unittest.mock.patch("sys.stdout", new=io.StringIO()):
            out = Path(d) / "result.json"
            code = pqassay.main(["--endpoint", "example.com", "--json-out", str(out)])
            result = json.loads(out.read_text())
        self.assertEqual(code, 2)
        self.assertEqual(result["overall"], "error")
        self.assertTrue(result["error"].startswith("inconclusive: 1 of 28"), result["error"])



class LaneTest(unittest.TestCase):
    """Each control server instance has one client at a time (s_server
    serves connections one after another)."""

    def test_every_handshake_runs_once_against_its_own_server(self):
        plan = controls.expected_answers(pqassay.SERVER_PEER_PROFILES)
        lanes = controls.lanes(plan)
        self.assertEqual(sorted(i for items in lanes.values() for i in items),
                         sorted(plan))
        for (server, index), items in lanes.items():
            self.assertLess(index, controls.LANES)
            self.assertTrue(all(item[1] == server for item in items))
        self.assertEqual(len(lanes), len(controls.CONTROL_SERVERS) * controls.LANES)

    def test_lanes_are_balanced(self):
        plan = controls.expected_answers(pqassay.SERVER_PEER_PROFILES)
        sizes = [len(items) for items in controls.lanes(plan).values()]
        self.assertLessEqual(max(sizes) - min(sizes), 1)


FIXTURES = ROOT / "tests" / "fixtures"


class ClientRoleControlsTest(unittest.TestCase):
    """Controls of the servers that judge the application as a client."""

    def test_every_client_role_server_is_controlled(self):
        servers = controls.client_role_servers(pqassay.CLIENT_PEER_PROFILES)
        self.assertEqual(len(servers), len(pqassay.CLIENT_ROLE_OPENSSL_SERVERS)
                         + len(pqassay.CLIENT_PEER_PROFILES))
        # The same OpenSSL servers as run_client_role, in the same order.
        self.assertEqual([s.openssl for s in servers[:3]],
                         [(img, list(args)) for img, args in pqassay.CLIENT_ROLE_OPENSSL_SERVERS])
        for server, prof in zip(servers[3:], pqassay.CLIENT_PEER_PROFILES):
            self.assertIs(server.profile, prof)
            self.assertEqual(server.hybrid, prof.expects == "hybrid")
            self.assertTrue(server.classical)

    def test_expected_answers(self):
        interop, fallback, preference = controls.client_role_servers([])
        answers = {(s.label.split()[0], img): controls.expected_client_answer(s, img)
                   for s in (interop, fallback, preference) for img in ("reference", "legacy")}
        self.assertEqual(answers, {
            ("interoperability", "reference"): "hybrid",
            ("interoperability", "legacy"): "no handshake",
            ("fallback", "reference"): "no handshake",
            ("fallback", "legacy"): "classical",
            ("hybrid", "reference"): "hybrid",
            ("hybrid", "legacy"): "classical"})

    def test_server_report_must_match_the_client_view(self):
        interop = controls.client_role_servers([])[0]
        label = controls.CONTROL_CLIENTS[0][0]
        agree = controls.judge_client_control(interop, label, "reference",
                                              probe(pqassay.HYBRID_GROUP),
                                              probe(pqassay.HYBRID_GROUP))
        self.assertTrue(agree.ok)
        # The server reports the expected answer, but the client saw no
        # handshake: the server's report cannot be trusted.
        disagree = controls.judge_client_control(interop, label, "reference",
                                                 probe(pqassay.HYBRID_GROUP), probe(ok=False))
        self.assertFalse(disagree.ok)
        self.assertIn("the server reported hybrid, the client saw no handshake",
                      disagree.answer)

    def test_server_view_reads_only_the_new_connection(self):
        trace = (FIXTURES / "s_server-3.5-hybrid-after-hrr.txt").read_text()
        legacy = (FIXTURES / "s_server-3.0-classic-ok.txt").read_text()
        self.assertEqual(controls._new_part(trace + legacy, trace), legacy)
        server = controls.client_role_servers([])[2]
        view = controls._server_view(server, controls._new_part(trace + legacy, trace), "")
        self.assertEqual(view.group, "X25519")
        self.assertFalse(view.hello_retry_request)
        # A log that was rotated or cut is read whole.
        self.assertEqual(controls._new_part("other", trace), "other")

    def test_inconclusive_message_names_the_server(self):
        fallback = controls.client_role_servers([])[1]
        wrong = controls.Control(controls.CONTROL_CLIENTS[1][0], fallback.label, "classical",
                                 probe(ok=False, errors=["no handshake completed"]))
        with self.assertRaises(controls.ControlError) as ctx:
            controls.evaluate([wrong], judges="servers")
        message = str(ctx.exception)
        self.assertIn("so the servers pqassay uses cannot be trusted", message)
        self.assertIn("OpenSSL 3.0 client (no PQC), against the fallback server (OpenSSL 3.0): "
                      "expected classical, got no handshake", message)


if __name__ == "__main__":
    unittest.main()
