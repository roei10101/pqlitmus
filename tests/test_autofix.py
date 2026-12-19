"""Tests for checks/autofix.py and checks/suggest.py that do not need Docker.

The end-to-end verification of the fixes (rebuild and re-run every check)
runs in tests/run_examples.py for the examples listed under "verify" in
tests/autofix_expected.json.
"""

import hashlib
import json
import os
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "checks"))

import pqassay  # noqa: E402
import autofix  # noqa: E402
import dep_bump  # noqa: E402
import image_bump  # noqa: E402
import suggest  # noqa: E402
import fork_comment  # noqa: E402
import cargo_bump  # noqa: E402

sys.path.insert(0, str(ROOT / "tests"))
from update_autofix_expected import example_config, failed_result, changes_for  # noqa: E402

EXPECTED = json.loads((ROOT / "tests" / "autofix_expected.json").read_text())
EXAMPLES = {k: v for k, v in json.loads((ROOT / "tests" / "expected.json").read_text()).items()
            if not k.startswith("_")}


class InRepo(unittest.TestCase):
    """Runs with the repository root as working directory, as the action does,
    so example paths are relative to it."""

    def setUp(self):
        self._cwd = os.getcwd()
        os.chdir(ROOT)

    def tearDown(self):
        os.chdir(self._cwd)


class ExampleChangesTest(InRepo):
    def test_every_failing_example_gets_exactly_the_expected_change(self):
        for key, want in EXAMPLES.items():
            if want["exit"] != 1:
                continue
            with self.subTest(example=key):
                self.assertEqual(
                    changes_for(key, want["checks"]), EXPECTED["changes"].get(key, []),
                    "tests/autofix_expected.json does not match the fix pqassay proposes "
                    "for this example; run python3 tests/update_autofix_expected.py "
                    "and review the diff")

    def test_update_script_leaves_the_file_unchanged(self):
        # The committed file is exactly what the regeneration script writes,
        # so running it after adding an example shows only the new entries.
        import update_autofix_expected
        with mock.patch("sys.stdout"):
            self.assertEqual(update_autofix_expected.main(["--check"]), 0)

    def test_update_script_check_and_write(self):
        import update_autofix_expected as tool
        stale = json.loads(tool.EXPECTED_FILE.read_text())
        removed = next(iter(stale["changes"]))
        del stale["changes"][removed]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "autofix_expected.json"
            path.write_text(tool.render(stale))
            with mock.patch.object(tool, "EXPECTED_FILE", path), mock.patch("sys.stdout"):
                self.assertEqual(tool.main(["--check"]), 1)
                self.assertNotIn(removed, json.loads(path.read_text())["changes"])
                self.assertEqual(tool.main([]), 0)
                self.assertEqual(json.loads(path.read_text()), EXPECTED)

    def test_failures_no_key_exchange_setting_fixes_get_no_suggestion(self):
        cfg = example_config("nginx-weak-flat-list")
        self.assertTrue(autofix.find_changes(cfg, failed_result({"server.interop": "fail"})))
        for check in sorted(autofix.NOT_KEY_EXCHANGE):
            with self.subTest(check=check):
                result = failed_result({f"server.{check}": "fail", "server.interop": "pass"})
                self.assertEqual(autofix.find_changes(cfg, result), [])

    def test_every_template_has_a_verified_example(self):
        verified_templates = set()
        for key, status in EXPECTED["verify"].items():
            self.assertIn(key, EXAMPLES, key)
            if status == "verified":
                self.assertIn(key, EXPECTED["changes"], key)
                verified_templates |= {c["template"] for c in EXPECTED["changes"][key]}
        templates = (set(autofix.TLS_TEMPLATES) | set(autofix.SSH_TEMPLATES)
                     | set(image_bump.UPGRADES) | dep_bump.TEMPLATES)
        self.assertEqual(templates - verified_templates, set())

    def test_fixes_are_stable(self):
        # A fixed line is left alone when pqassay looks at it again.
        templates = {**autofix.TLS_TEMPLATES, **autofix.SSH_TEMPLATES}
        for key, changes in EXPECTED["changes"].items():
            cfg = example_config(key)
            roles = [r for r in (cfg.server, cfg.client) if r is not None]
            prefer = next((r.require_group for r in roles if r.require_group), autofix.HYBRID)
            for change in changes:
                with self.subTest(example=key, line=change["line"]), \
                        tempfile.TemporaryDirectory() as tmp:
                    path = Path(tmp) / Path(change["path"]).name
                    path.write_text("\n".join(change["new"]) + "\n")
                    self.assertEqual(autofix.find_changes_in_file(path, path.name, templates,
                                                                  prefer), [])

    def test_a_prebuilt_image_role_is_left_alone(self):
        # image: has no source in the checkout to change; the built role of
        # the same configuration still gets its fix, and verification copies
        # and relocates only the built role.
        from dataclasses import replace
        cfg = example_config("nginx-broken-old-curves")
        cfg = replace(cfg, client=pqassay.RoleConfig(dockerfile=None, context=None,
                                                     image="prebuilt/client:1"))
        changes = autofix.find_changes(cfg, failed_result(
            EXAMPLES["nginx-broken-old-curves"]["checks"]))
        self.assertEqual([c.path for c in changes],
                         ["examples/nginx-broken-old-curves/nginx.conf"])
        with tempfile.TemporaryDirectory() as tmp:
            autofix._copy_sources(cfg, Path(tmp))
            moved = autofix._relocate(cfg, Path(tmp))
            copied = Path(tmp) / "examples" / "nginx-broken-old-curves"
            self.assertEqual(moved.server.context, copied)
            self.assertTrue((copied / "nginx.conf").is_file())
        self.assertEqual(moved.client.image, "prebuilt/client:1")
        self.assertIsNone(moved.client.context)

    def test_patch_applies_and_matches_changes(self):
        cfg = example_config("nginx-broken-old-curves")
        changes = autofix.find_changes(cfg, failed_result(
            EXAMPLES["nginx-broken-old-curves"]["checks"]))
        patch = autofix.unified_diff(cfg.source_root, changes)
        self.assertIn("-        ssl_ecdh_curve X25519:secp384r1;", patch)
        self.assertIn('+        ssl_ecdh_curve "X25519MLKEM768 / X25519:secp384r1:P-256";', patch)
        self.assertTrue(patch.startswith("--- a/examples/nginx-broken-old-curves/nginx.conf\n"
                                         "+++ b/examples/nginx-broken-old-curves/nginx.conf\n"))


class GroupListTest(unittest.TestCase):
    def test_openssl_lists(self):
        f = autofix.fix_openssl_groups
        self.assertEqual(f("X25519:P-256"), "X25519MLKEM768 / X25519:P-256")
        self.assertEqual(f("X25519MLKEM768"), "X25519MLKEM768 / X25519:P-256")
        self.assertEqual(f("prime256v1"), "X25519MLKEM768 / X25519:prime256v1")
        self.assertEqual(f("X25519MLKEM768:X25519:P-256"), "X25519MLKEM768 / X25519:P-256")
        self.assertEqual(f("x25519:secp384r1", spaced=False),
                         "X25519MLKEM768/x25519:secp384r1:P-256")
        self.assertIsNone(f("X25519MLKEM768 / X25519:P-256"))
        self.assertIsNone(f("x25519mlkem768 / x25519 : p-256"))

    def test_openssl_lists_with_a_policy_group(self):
        f = autofix.fix_openssl_groups
        self.assertEqual(f("X25519MLKEM768 / SecP384r1MLKEM1024 / X25519:P-256",
                           prefer="SecP384r1MLKEM1024"),
                         "SecP384r1MLKEM1024:X25519MLKEM768 / X25519:P-256")
        self.assertIsNone(f("SecP384r1MLKEM1024:X25519MLKEM768 / X25519:P-256",
                            prefer="SecP384r1MLKEM1024"))

    def test_unknown_or_advanced_syntax_is_left_alone(self):
        for value in ("DEFAULT", "?X25519:P-256", "*X25519MLKEM768 / X25519", "-X448:X25519",
                      "X25519:brainpool-something", "X25519::P-256", ""):
            with self.subTest(value=value):
                self.assertIsNone(autofix.fix_openssl_groups(value))

    def test_flat_name_lists(self):
        go = (autofix.GO_PQ, autofix.GO_CLASSICAL, "X25519MLKEM768", "X25519", "CurveP256")
        self.assertEqual(autofix.fix_name_list(["CurveP256"], *go),
                         ["X25519MLKEM768", "X25519", "CurveP256"])
        self.assertIsNone(autofix.fix_name_list(["X25519MLKEM768", "X25519", "CurveP256"], *go))
        self.assertIsNone(autofix.fix_name_list(["CurveP256", "Bogus"], *go))

    def test_ssh_kex(self):
        f = autofix.fix_ssh_kex
        self.assertEqual(f("curve25519-sha256"),
                         "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,"
                         "curve25519-sha256")
        self.assertEqual(f("mlkem768x25519-sha256"),
                         "mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,"
                         "curve25519-sha256,curve25519-sha256@libssh.org")
        self.assertIsNone(f("mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256"))
        for relative in ("+mlkem768x25519-sha256", "-diffie-hellman-group1-sha1", "^x"):
            self.assertIsNone(f(relative))
        self.assertIsNone(f("curve25519-sha256,BAD NAME"))


class TemplateTest(unittest.TestCase):
    def changes(self, name: str, text: str, prefer: str = autofix.HYBRID):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / name
            path.write_text(text)
            templates = {**autofix.TLS_TEMPLATES, **autofix.SSH_TEMPLATES}
            return autofix.find_changes_in_file(path, name, templates, prefer)

    def test_comments_are_skipped(self):
        for name, line in (("nginx.conf", "# ssl_ecdh_curve X25519;"),
                           ("server.py", "# ctx.set_ecdh_curve('prime256v1')"),
                           ("server.js", "// ecdhCurve: 'X25519',"),
                           ("sshd_config", "#KexAlgorithms curve25519-sha256")):
            with self.subTest(name=name):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_c_preprocessor_is_not_a_comment(self):
        [c] = self.changes("server.c", '#define TLS_GROUPS "X25519:P-256"\n')
        self.assertEqual(c.new, ['#define TLS_GROUPS "X25519MLKEM768 / X25519:P-256"'])

    def test_go_mod_old_go_line_gets_godebug(self):
        [c] = self.changes("go.mod", "module x\n\ngo 1.23.4\n\nrequire a v1\n")
        self.assertEqual((c.template, c.start_line, c.end_line), ("go-mod-tlsmlkem", 3, 3))
        self.assertEqual(c.new[0], "go 1.23.4")
        self.assertEqual(c.new[-1], "godebug tlsmlkem=1")

    def test_go_mod_new_go_line_is_left_alone(self):
        for line in ("go 1.24", "go 1.24.0", "go 1.27.5", "go 2.0"):
            with self.subTest(line=line):
                self.assertEqual(self.changes("go.mod", f"module x\n{line}\n"), [])

    def test_go_mod_explicit_setting_wins_over_the_go_line(self):
        [c] = self.changes("go.mod", "module x\ngo 1.21\ngodebug tlsmlkem=0\n")
        self.assertEqual((c.start_line, c.new), (3, ["godebug tlsmlkem=1"]))
        [c] = self.changes("go.mod", "module x\ngo 1.21\ngodebug (\n\tdefault=go1.21\n"
                                     "\ttlsmlkem=0\n)\n")
        self.assertEqual((c.start_line, c.new), (5, ["\ttlsmlkem=1"]))
        # Already turned on: nothing to do.
        self.assertEqual(self.changes("go.mod", "go 1.21\ngodebug tlsmlkem=1\n"), [])

    def test_go_mod_comments_do_not_count_as_settings(self):
        [c] = self.changes("go.mod", "// we used to set tlsmlkem=0 here\ngo 1.22\n")
        self.assertEqual(c.start_line, 2)
        self.assertEqual(self.changes("go.mod", "go 1.24\n// godebug tlsmlkem=0\n"), [])

    def test_go_debug_directive(self):
        [c] = self.changes("main.go", "//go:debug x509sha1=1,tlsmlkem=0\npackage main\n")
        self.assertEqual(c.new, ["//go:debug x509sha1=1,tlsmlkem=1"])
        # Only the directive: the same text in a string or a comment is left alone.
        self.assertEqual(self.changes("main.go", 'package main\nvar s = "tlsmlkem=0"\n'
                                                 "// tlsmlkem=0\n"), [])

    def test_go_mod_is_searched(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "go.mod").write_text("go 1.23\n")
            self.assertEqual([p.name for p in autofix._source_files(Path(tmp))], ["go.mod"])

    def test_perl_ssl_ecdh_curve(self):
        [c] = self.changes("server.pl", "my %o = (SSL_ecdh_curve => 'X25519:prime256v1');\n")
        self.assertEqual(c.template, "perl-ssl-ecdh-curve")
        self.assertEqual(c.new, ["my %o = (SSL_ecdh_curve => 'X25519MLKEM768 / X25519:prime256v1');"])
        self.assertEqual(c.alternative, ["my %o = (SSL_ecdh_curve => 'X25519MLKEM768:X25519:prime256v1');"])
        # A single curve becomes a list (it has a ":", so IO::Socket::SSL
        # passes it to SSL_CTX_set1_groups_list); quoted keys work too.
        [c] = self.changes("Server.pm", '    "SSL_ecdh_curve" => "prime256v1",\n')
        self.assertEqual(c.new, ['    "SSL_ecdh_curve" => "X25519MLKEM768 / X25519:prime256v1",'])
        # Already hybrid, a variable, or "auto": left alone.
        for line in ("SSL_ecdh_curve => 'X25519MLKEM768 / X25519:P-256',", "SSL_ecdh_curve => $c,",
                     "SSL_ecdh_curve => 'auto',"):
            with self.subTest(line=line):
                self.assertEqual(self.changes("server.pl", line + "\n"), [])


    def test_openssl_max_proto_version(self):
        for old in ("TLS1_2_VERSION", "TLS1_1_VERSION", "TLS1_VERSION"):
            with self.subTest(old=old):
                [c] = self.changes("server.c", f"    || !SSL_CTX_set_max_proto_version(ctx, {old})\n")
                self.assertEqual(c.template, "openssl-max-proto-version")
                self.assertEqual(c.new, ["    || !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION)"])
        [c] = self.changes("conn.cpp", "SSL_set_max_proto_version(ssl.get(), TLS1_2_VERSION);\n")
        self.assertEqual(c.new, ["SSL_set_max_proto_version(ssl.get(), TLS1_3_VERSION);"])
        # The minimum, TLS 1.3 already, "highest" (0) and other languages: left alone.
        for name, line in (("server.c", "SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);"),
                           ("server.c", "SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION);"),
                           ("server.c", "SSL_CTX_set_max_proto_version(ctx, 0);"),
                           ("server.py", "SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION)")):
            with self.subTest(line=line):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_nginx_ssl_protocols(self):
        [c] = self.changes("nginx.conf", "    ssl_protocols TLSv1.2;\n")
        self.assertEqual(c.template, "nginx-ssl-protocols")
        self.assertEqual(c.new, ["    ssl_protocols TLSv1.2 TLSv1.3;"])
        [c] = self.changes("site.conf", "ssl_protocols TLSv1 TLSv1.1 TLSv1.2; # legacy\n")
        self.assertEqual(c.new, ["ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3; # legacy"])
        # TLS 1.3 already allowed, a variable, or a comment: left alone.
        for line in ("ssl_protocols TLSv1.2 TLSv1.3;", "ssl_protocols TLSv1.3;",
                     "ssl_protocols $protocols;", "# ssl_protocols TLSv1.2;"):
            with self.subTest(line=line):
                self.assertEqual(self.changes("nginx.conf", line + "\n"), [])

    def test_go_max_version(self):
        for old in ("VersionTLS12", "VersionTLS11", "VersionTLS10"):
            with self.subTest(old=old):
                [c] = self.changes("main.go", f"\t\tMaxVersion: tls.{old},\n")
                self.assertEqual((c.template, c.new), ("go-max-version", ["\t\tMaxVersion: tls.VersionTLS13,"]))
        [c] = self.changes("tls.go", "cfg.MaxVersion = tls.VersionTLS12 // legacy\n")
        self.assertEqual(c.new, ["cfg.MaxVersion = tls.VersionTLS13 // legacy"])
        # TLS 1.3, MinVersion, a variable, or not Go: left alone.
        for name, line in (("main.go", "MaxVersion: tls.VersionTLS13,"),
                           ("main.go", "MinVersion: tls.VersionTLS12,"),
                           ("main.go", "MaxVersion: maxVersion,"),
                           ("main.py", "MaxVersion: tls.VersionTLS12,")):
            with self.subTest(line=line):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_python_max_version(self):
        for old in ("TLSv1_2", "TLSv1_1", "TLSv1"):
            with self.subTest(old=old):
                [c] = self.changes("server.py", f"    ctx.maximum_version = ssl.TLSVersion.{old}\n")
                self.assertEqual((c.template, c.new),
                                 ("python-max-version", ["    ctx.maximum_version = ssl.TLSVersion.TLSv1_3"]))
        [c] = self.changes("app.py", "context.maximum_version = TLSVersion.TLSv1_2  # legacy\n")
        self.assertEqual(c.new, ["context.maximum_version = TLSVersion.TLSv1_3  # legacy"])
        # TLS 1.3, MAXIMUM_SUPPORTED, minimum_version, or not Python: left alone.
        for name, line in (("server.py", "ctx.maximum_version = ssl.TLSVersion.TLSv1_3"),
                           ("server.py", "ctx.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED"),
                           ("server.py", "ctx.minimum_version = ssl.TLSVersion.TLSv1_2"),
                           ("server.rb", "ctx.maximum_version = ssl.TLSVersion.TLSv1_2")):
            with self.subTest(line=line):
                self.assertEqual(self.changes(name, line + "\n"), [])

    def test_haproxy_bind_line(self):
        [c] = self.changes("haproxy.cfg", "    bind :443 ssl crt /x.pem curves X25519:P-256 alpn h2\n")
        self.assertEqual(c.new, ["    bind :443 ssl crt /x.pem curves X25519MLKEM768/X25519:P-256 alpn h2"])
        self.assertIn("for clients without post-quantum support", c.explanation)

    def test_haproxy_backend_lines_speak_of_servers(self):
        for line in ("    ssl-default-server-curves X25519:P-256\n",
                     "    server app app:9443 ssl verify none curves X25519:P-256\n",
                     "    default-server ssl curves X25519:P-256\n"):
            [c] = self.changes("haproxy.cfg", line)
            self.assertIn("X25519MLKEM768/X25519:P-256", c.new[0], line)
            self.assertIn("for backend servers without post-quantum support", c.explanation)

    def test_yaml_flow_and_toml_lists(self):
        [c] = self.changes("dynamic.toml", 'curvePreferences = ["CurveP256"]\n')
        self.assertEqual(c.new, ['curvePreferences = ["X25519MLKEM768", "X25519", "CurveP256"]'])
        [c] = self.changes("envoy.yaml", '  ecdh_curves: ["P-256"]\n')
        self.assertEqual(c.new, ['  ecdh_curves: ["X25519MLKEM768", "X25519", "P-256"]'])

    def test_java_system_property_and_erlang_tuple(self):
        [c] = self.changes("Main.java",
                           '    System.setProperty("jdk.tls.namedGroups", "secp256r1");\n')
        self.assertEqual(c.new, ['    System.setProperty("jdk.tls.namedGroups", '
                                 '"X25519MLKEM768,x25519,secp256r1");'])
        [c] = self.changes("sys.config", "  {supported_groups, [x25519, secp256r1]},\n")
        self.assertEqual(c.new, ["  {supported_groups, [x25519mlkem768, x25519, secp256r1]},"])

    def test_policy_restricts_to_openssl_lists(self):
        self.assertEqual(self.changes("main.go", "\tCurvePreferences: []tls.CurveID{tls.X25519},\n",
                                      prefer="SecP384r1MLKEM1024"), [])
        [c] = self.changes("nginx.conf", "ssl_ecdh_curve X25519;\n", prefer="SecP384r1MLKEM1024")
        self.assertEqual(c.new, ['ssl_ecdh_curve "SecP384r1MLKEM1024:X25519MLKEM768 / '
                                 'X25519:P-256";'])

    def test_multi_line_change_keeps_line_numbers(self):
        text = "a: 1\ncurvePreferences:\n  - CurveP256\nb: 2\n"
        [c] = self.changes("dynamic.yml", text)
        self.assertEqual((c.start_line, c.end_line), (2, 3))
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "dynamic.yml").write_text(text)
            autofix.apply_changes(Path(tmp), [c])
            self.assertEqual((Path(tmp) / "dynamic.yml").read_text(),
                             "a: 1\ncurvePreferences:\n  - X25519MLKEM768\n  - X25519\n"
                             "  - CurveP256\nb: 2\n")

    def test_apply_refuses_a_changed_file(self):
        [c] = self.changes("nginx.conf", "ssl_ecdh_curve X25519;\n")
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "nginx.conf").write_text("ssl_ecdh_curve P-256;\n")
            with self.assertRaises(ValueError):
                autofix.apply_changes(Path(tmp), [c])


class ProposeTest(InRepo):
    KEY = "nginx-broken-old-curves"

    def setUp(self):
        super().setUp()
        self.cfg = example_config(self.KEY)
        self.result = failed_result(EXAMPLES[self.KEY]["checks"])

    def passing(self, cfg, suffix):
        # The relocated copy has the fix applied and lives elsewhere.
        self.assertNotEqual(cfg.source_root, self.cfg.source_root)
        fixed = (cfg.server.context / "nginx.conf").read_text()
        self.assertIn('ssl_ecdh_curve "X25519MLKEM768 / X25519:secp384r1:P-256";', fixed)
        return failed_result({cid: "pass" for cid in EXAMPLES[self.KEY]["checks"]})

    def test_verified(self):
        fixes = autofix.propose(self.cfg, self.result, self.passing)
        self.assertEqual(fixes["status"], "verified")
        self.assertEqual(fixes["changes"][0]["template"], "nginx-ssl-ecdh-curve")
        report = "\n".join(autofix.render(fixes))
        self.assertIn("### 🔧 Verified fix", report)
        self.assertIn("```diff", report)

    def test_not_verified_when_still_failing_or_worse(self):
        def still_failing(cfg, suffix):
            checks = dict(EXAMPLES[self.KEY]["checks"])
            checks["server.fallback"] = "fail"  # passed before
            return failed_result(checks)
        fixes = autofix.propose(self.cfg, self.result, still_failing)
        self.assertEqual(fixes["status"], "not-verified")
        report = "\n".join(autofix.render(fixes))
        self.assertIn("### No verified fix", report)
        self.assertIn("got worse: `server.fallback`", report)
        self.assertIn("not verified as a fix; do not apply blindly", report)

    def test_flat_list_is_the_second_attempt(self):
        seen = []

        def tuples_rejected(cfg, suffix):
            fixed = (cfg.server.context / "nginx.conf").read_text()
            seen.append(fixed)
            if " / " in fixed:
                raise pqassay.InfraError("the application container exited during start-up")
            return self.passing_flat()
        fixes = autofix.propose(self.cfg, self.result, tuples_rejected)
        self.assertEqual(len(seen), 2)
        self.assertEqual((fixes["status"], fixes["attempt"]), ("verified", 2))
        self.assertEqual(fixes["changes"][0]["new"],
                         ['        ssl_ecdh_curve "X25519MLKEM768:X25519:secp384r1:P-256";'])
        self.assertIn("one plain list", fixes["changes"][0]["explanation"])
        self.assertNotIn("alternative", fixes["changes"][0])

    def passing_flat(self):
        return failed_result({cid: "pass" for cid in EXAMPLES[self.KEY]["checks"]})

    def test_infrastructure_error_is_not_verified(self):
        def broken(cfg, suffix):
            raise pqassay.InfraError("docker build failed:\nlog")
        fixes = autofix.propose(self.cfg, self.result, broken)
        self.assertEqual(fixes["status"], "not-verified")
        self.assertIn("docker build failed", fixes["message"])

    def test_skipped_without_enough_time(self):
        fixes = autofix.propose(self.cfg, self.result, self.fail_if_called,
                                time_left=lambda: 60.0, estimated_run_s=100.0)
        self.assertEqual(fixes["status"], "skipped")
        self.assertIn("timeout-minutes", fixes["message"])

    def fail_if_called(self, cfg, suffix):
        self.fail("verification must not run")

    def test_nothing_to_change_and_not_needed(self):
        # The certificate, not a key exchange setting, is what fails here.
        cfg = example_config("broken-mldsa-only")
        fixes = autofix.propose(cfg, failed_result(EXAMPLES["broken-mldsa-only"]["checks"]),
                                self.fail_if_called)
        self.assertEqual(fixes["status"], "none")
        self.assertEqual(autofix.propose(self.cfg, {"overall": "pass", "checks": []},
                                         self.fail_if_called), {"status": "not-needed"})

    def test_checks_that_stop_applying(self):
        before = failed_result({"client.policy-group": "fail",
                                "client.hybrid-share-validation": "pass"})
        verified, outcome = autofix.judge(before, failed_result({"client.policy-group": "pass"}))
        self.assertTrue(verified)
        self.assertIn({"id": "client.hybrid-share-validation", "before": "pass", "after": None},
                      outcome)
        before["checks"][1]["status"] = "warn"
        self.assertFalse(autofix.judge(before, failed_result({"client.policy-group": "pass"}))[0])

    def test_report_cannot_be_broken_out_of(self):
        fixes = {"status": "verified", "patch": "+x ``````` y\n",
                 "changes": [{"path": "a`b/c", "start_line": 1, "explanation": "e"}],
                 "verification": {"overall": "pass", "checks": []}}
        report = autofix.render(fixes)
        self.assertIn("````````diff", report)
        self.assertIn("`a?b/c`", "\n".join(report))


class ImageBumpTest(unittest.TestCase):
    PINNED = "sha256:" + "a" * 64
    NEW = "sha256:" + "b" * 64

    def test_parse_ref(self):
        ref = image_bump.parse_ref(f"localhost:5000/team/php:8.5-apache-bookworm@{self.PINNED}")
        self.assertEqual((ref.name, ref.tag, ref.digest),
                         ("localhost:5000/team/php", "8.5-apache-bookworm", self.PINNED))
        self.assertEqual(image_bump.parse_ref("ubuntu").tag, None)
        self.assertIsNone(image_bump.parse_ref("php:8@sha256:short"))

    def test_debian_trixie(self):
        f = image_bump.debian_trixie
        self.assertEqual(f("ruby", "4.0-slim-bookworm"), "4.0-slim-trixie")
        self.assertEqual(f("python", "3.15-slim-bookworm"), "3.15-slim-trixie")
        self.assertIsNone(f("php", "8.5-apache"))
        self.assertIsNone(f("x", "notbookwormish"))
        # OpenResty bundles its own OpenSSL; trixie would change nothing.
        self.assertIsNone(f("openresty", "1.31.9.1-2-bookworm"))

    def test_temurin_25(self):
        f = image_bump.temurin_25
        self.assertEqual(f("eclipse-temurin", "21.0.13.1_2-jre"), "25-jre")
        self.assertEqual(f("eclipse-temurin", "25.0.1_8-jdk-noble"), "25-jdk-noble")
        self.assertEqual(f("eclipse-temurin", "17"), "25")
        self.assertIsNone(f("eclipse-temurin", "25.0.5.1_2-jre"))
        self.assertIsNone(f("eclipse-temurin", "27.0.1.1_4-jdk"))
        self.assertIsNone(f("eclipse-temurin", "latest"))
        self.assertEqual(f("maven", "3.10.3-eclipse-temurin-21"), "3.10.3-eclipse-temurin-25")
        self.assertEqual(f("gradle", "9.1-jdk21"), "9.1-jdk25")
        # A build stage's JDK is left alone: only the final stage runs.
        self.assertIsNone(f("maven", "3.10.3-eclipse-temurin-21", False))
        self.assertIsNone(f("maven", "3.10.3-eclipse-temurin-27"))

    def test_otp_29(self):
        f = image_bump.otp_29
        self.assertEqual(f("elixir", "1.20-otp-28-slim"), "1.20-otp-29-slim")
        self.assertEqual(f("elixir", "1.20-otp-28.5-alpine"), "1.20-otp-29-alpine")
        self.assertEqual(f("erlang", "28.5-slim"), "29-slim")
        self.assertEqual(f("erlang", "27"), "29")
        self.assertIsNone(f("elixir", "1.20-otp-29-slim"))
        self.assertIsNone(f("erlang", "29.1"))
        self.assertIsNone(f("erlang", "latest"))

    def test_envoy_1_40(self):
        f = image_bump.envoy_1_40
        self.assertEqual(f("envoy", "v1.39.6"), "v1.40-latest")
        self.assertEqual(f("envoy", "distroless-v1.39-latest"), "distroless-v1.40-latest")
        self.assertEqual(f("envoy", "contrib-v1.38.2"), "contrib-v1.40-latest")
        self.assertIsNone(f("envoy", "v1.40.2"))
        self.assertIsNone(f("envoy", "dev-0123abc"))
        self.assertIsNone(f("nginx", "v1.39.6"))

    def test_dotnet_resolute(self):
        f = image_bump.dotnet_resolute
        self.assertEqual(f("aspnet", "10.0"), "10.0-resolute")
        self.assertEqual(f("aspnet", "10.0.1-noble-chiseled"), "10.0-resolute-chiseled")
        self.assertEqual(f("runtime-deps", "10.0-azurelinux3.0"), "10.0-resolute")
        self.assertEqual(f("sdk", "10.0"), "10.0-resolute")
        self.assertIsNone(f("sdk", "10.0", False))  # build stage
        self.assertIsNone(f("aspnet", "10.0-alpine3.22"))
        self.assertIsNone(f("aspnet", "10.0-resolute"))
        self.assertIsNone(f("aspnet", "9.0"))
        self.assertIsNone(f("runtime-deps", "10.0-azurelinux3.0-chiseled"))

    def test_deno_latest(self):
        f = image_bump.deno_latest
        self.assertEqual(f("deno", "2.4.1"), "latest")
        self.assertEqual(f("deno", "alpine-2.4.1"), "alpine")
        self.assertEqual(f("deno", "distroless-2.0.6"), "distroless")
        self.assertIsNone(f("deno", "2.4.2"))
        self.assertIsNone(f("deno", "latest"))
        self.assertIsNone(f("node", "2.4.1"))

    def test_node_lts(self):
        f = image_bump.node_lts
        self.assertEqual(f("node", "20-bookworm-slim"), "24-bookworm-slim")
        self.assertEqual(f("node", "18.20.4-alpine3.20"), "24-alpine")
        self.assertEqual(f("node", "20"), "24")
        self.assertIsNone(f("node", "22-slim"))
        self.assertIsNone(f("node", "lts-iron"))
        # Node bundles OpenSSL: a newer Debian under it changes nothing.
        self.assertIsNone(image_bump.debian_trixie("node", "24-bookworm-slim"))
        [(_, template, new, _, _)] = image_bump.find_upgrades(["FROM node:20-bookworm-slim"])
        self.assertEqual((template, new), ("image-node-lts", "FROM node:24-bookworm-slim"))

    def test_image_digest_is_the_hash_of_the_manifest_bytes(self):
        raw = b'{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json"}'
        done = mock.Mock(returncode=0, stdout=raw)
        with mock.patch.object(pqassay.subprocess, "run", return_value=done) as run:
            digest = pqassay.image_digest("mirror.gcr.io/library/php:8.5-apache-trixie")
        self.assertEqual(digest, "sha256:" + hashlib.sha256(raw).hexdigest())
        self.assertIn("--raw", run.call_args.args[0])
        for proc in (mock.Mock(returncode=1, stdout=b""),
                     mock.Mock(returncode=0, stdout=b"not json"),
                     mock.Mock(returncode=0, stdout=b'{"schemaVersion":1}')):
            with mock.patch.object(pqassay.subprocess, "run", return_value=proc):
                self.assertIsNone(pqassay.image_digest("x:1"))

    def test_from_lines(self):
        lines = ["ARG REG=mirror.gcr.io/library",
                 f"FROM --platform=linux/amd64 ${{REG}}/php:8.5-bookworm@{self.PINNED} AS base",
                 "RUN true", "FROM php:8.5-cli-bookworm AS tools", "FROM base AS app",
                 "COPY --from=tools /usr/local/bin/php /tools/php", "FROM app"]
        found = image_bump.find_upgrades(lines)
        # base is under the final stage (FROM app, FROM base). tools is only
        # copied from, and moves with base so both stay on one release.
        self.assertEqual([(i, new) for i, _, new, _, _ in found], [
            (1, "FROM --platform=linux/amd64 ${REG}/php:8.5-trixie@"
                + image_bump.DIGEST_PLACEHOLDER + " AS base"),
            (3, "FROM php:8.5-cli-trixie AS tools")])
        self.assertEqual(image_bump.runtime_stages(lines), {1, 4, 6})
        self.assertEqual(image_bump.arg_defaults(lines), {"REG": "mirror.gcr.io/library"})

    def test_build_stage_on_bookworm_is_not_upgraded(self):
        # A Haskell (or Go, Rust) build on a bookworm image whose binary is
        # copied onto another runtime image: the runtime's OpenSSL counts.
        lines = ["FROM haskell:9.14.1-slim-bookworm AS build", "RUN cabal build",
                 "FROM ubuntu:26.04", "COPY --from=build /out/server /app/server"]
        self.assertEqual(image_bump.find_upgrades(lines), [])
        self.assertEqual(image_bump.runtime_stages(lines), {2})
        self.assertEqual(image_bump.runtime_stages(["RUN true"]), set())

    def test_build_stage_follows_its_runtime_stage(self):
        # Gems with C extensions built on bookworm and run on trixie: both
        # stages move to trixie together.
        lines = ["FROM ruby:4.0-bookworm AS build", "RUN bundle install",
                 "FROM ruby:4.0-slim-bookworm",
                 "COPY --from=build /usr/local/bundle /usr/local/bundle"]
        self.assertEqual([(i, new) for i, _, new, _, _ in image_bump.find_upgrades(lines)],
                         [(0, "FROM ruby:4.0-trixie AS build"), (2, "FROM ruby:4.0-slim-trixie")])

    def test_lookup_names(self):
        regs = ["mirror.gcr.io/library", "public.ecr.aws/docker/library"]
        self.assertEqual(image_bump.lookup_names("${PQASSAY_BASE_REGISTRY}/php", {}, regs),
                         ["mirror.gcr.io/library/php", "public.ecr.aws/docker/library/php"])
        self.assertEqual(image_bump.lookup_names("php", {}, regs),
                         ["php", "mirror.gcr.io/library/php", "public.ecr.aws/docker/library/php"])
        self.assertEqual(image_bump.lookup_names("${UNKNOWN}/php", {}, regs), [])
        self.assertEqual(image_bump.lookup_names("${R}/php", {"R": "ghcr.io/o"}, regs),
                         ["ghcr.io/o/php"])

    def change(self, lookup=("a:1", "b:1")):
        return autofix.Change("Dockerfile", 1, 1, ["FROM x:bookworm@" + self.PINNED],
                              ["FROM x:trixie@" + image_bump.DIGEST_PLACEHOLDER],
                              "image-debian-trixie", "e", lookup=list(lookup))

    def test_pins_are_resolved_or_the_change_is_dropped(self):
        asked = []

        def resolver(ref):
            asked.append(ref)
            return self.NEW if ref == "b:1" else None
        done, dropped = autofix.resolve_pins([self.change()], resolver)
        self.assertEqual(asked, ["a:1", "b:1"])
        self.assertEqual(done[0].new, ["FROM x:trixie@" + self.NEW])
        self.assertEqual(dropped, [])
        done, dropped = autofix.resolve_pins([self.change()], lambda ref: "sha256:bad")
        self.assertEqual(done, [])
        self.assertIn("could not look up the digest", dropped[0])


class ImageFixTest(InRepo):
    KEY = "php-apache-broken-bookworm"

    def test_image_upgrade_is_verified_with_the_new_digest(self):
        cfg = example_config(self.KEY)
        result = failed_result(EXAMPLES[self.KEY]["checks"])
        digest = "sha256:" + "c" * 64

        def run(fixed_cfg, suffix):
            text = fixed_cfg.server.dockerfile.read_text()
            self.assertIn(f"php:8.5-apache-trixie@{digest}", text)
            return failed_result({cid: "pass" for cid in EXAMPLES[self.KEY]["checks"]})
        fixes = autofix.propose(cfg, result, run, resolve_digest=lambda ref: digest)
        self.assertEqual(fixes["status"], "verified")
        self.assertNotIn("lookup", fixes["changes"][0])
        self.assertIn(digest, fixes["patch"])

    def test_library_upgrade_is_resolved_before_verifying(self):
        key = "python-paramiko-client-broken-old-cryptography"
        cfg = example_config(key)
        new_hash = "e" * 64

        def run(fixed_cfg, suffix):
            text = (fixed_cfg.ssh_client.context / "requirements.txt").read_text()
            self.assertIn(f"cryptography==51.0.1 --hash=sha256:{new_hash}\n", text)
            return failed_result({cid: "pass" for cid in EXAMPLES[key]["checks"]})
        fixes = autofix.propose(cfg, failed_result(EXAMPLES[key]["checks"]), run,
                                resolve_pypi=lambda pending: ("51.0.1", [new_hash]))
        self.assertEqual(fixes["status"], "verified")
        self.assertNotIn("pending", fixes["changes"][0])

    def test_no_digest_no_fix(self):
        cfg = example_config(self.KEY)
        fixes = autofix.propose(cfg, failed_result(EXAMPLES[self.KEY]["checks"]),
                                lambda c, s: self.fail("must not run"),
                                resolve_digest=lambda ref: None)
        self.assertEqual(fixes["status"], "none")
        self.assertIn("could not look up the digest", fixes["message"])

    def test_configuration_is_tried_before_the_image(self):
        digest = "sha256:" + "d" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pqassay.yml").write_text("version: 0\nserver:\n  port: 8443\n")
            (root / "Dockerfile").write_text(
                "FROM php:8.5-apache-bookworm@sha256:" + "a" * 64 + "\n")
            (root / "httpd.conf").write_text("SSLOpenSSLConfCmd Curves X25519:P-256\n")
            cwd = os.getcwd()
            os.chdir(root)
            try:
                cfg = pqassay.load_config(Path("pqassay.yml"))
            finally:
                os.chdir(cwd)
            result = failed_result({"server.interop": "fail"})
            for config_alone_passes, expected_runs in ((True, 1), (False, 3)):
                runs = []

                def run(fixed_cfg, suffix):
                    runs.append((fixed_cfg.server.dockerfile.read_text(),
                                 (fixed_cfg.server.context / "httpd.conf").read_text()))
                    image_changed = "trixie" in runs[-1][0]
                    ok = config_alone_passes or image_changed
                    return failed_result({"server.interop": "pass" if ok else "fail"})
                with self.subTest(config_alone_passes=config_alone_passes):
                    fixes = autofix.propose(cfg, result, run, resolve_digest=lambda ref: digest)
                    self.assertEqual(fixes["status"], "verified")
                    self.assertEqual(len(runs), expected_runs)
                    # The first attempt changes only the configuration.
                    self.assertNotIn("trixie", runs[0][0])
                    self.assertIn("X25519MLKEM768", runs[0][1])
                    templates = [c["template"] for c in fixes["changes"]]
                    if config_alone_passes:
                        self.assertEqual(templates, ["apache-sslopensslconfcmd"])
                    else:
                        # Attempts: tuples, flat list, then with the image.
                        self.assertEqual(templates, ["apache-sslopensslconfcmd",
                                                     "image-debian-trixie"])
                        self.assertIn(f"php:8.5-apache-trixie@{digest}", runs[-1][0])


class DepBumpTest(unittest.TestCase):
    OLD = "a" * 64
    SDIST = "b" * 64

    def pypi(self, version="51.0.1"):
        releases = {
            "47.0.0": [("cryptography-47.0.0-cp311-abi3-manylinux_2_34_x86_64.whl", self.OLD),
                       ("cryptography-47.0.0.tar.gz", self.SDIST),
                       ("cryptography-47.0.0-cp311-abi3-win_amd64.whl", "c" * 64)],
            version: [(f"cryptography-{version}-cp311-abi3-manylinux_2_34_x86_64.whl", "1" * 64),
                      (f"cryptography-{version}.tar.gz", "2" * 64),
                      (f"cryptography-{version}-cp311-abi3-macosx_11_0_arm64.whl", "3" * 64)]}

        def get(url):
            files = releases["47.0.0" if "/47.0.0/" in url else version]
            return {"info": {"version": version},
                    "urls": [{"filename": f, "digests": {"sha256": h}} for f, h in files]}
        return get

    def pin(self, line):
        [(_, template, pending)] = dep_bump.find_pins([line])
        self.assertEqual(template, "pip-cryptography")
        return pending

    def test_find_pins(self):
        self.assertEqual(dep_bump.find_pins(["cryptography==48.0.0", "paramiko==5.1.0",
                                             "cryptography>=40", "# cryptography==47.0.0",
                                             "cryptography==47.0.0 \\", "  --hash=sha256:x"]),
                         [])
        pending = self.pin(f"Cryptography[ssh]==47.0.0 --hash=sha256:{self.OLD}  # pinned")
        self.assertEqual((pending["version"], pending["hashes"]), ("47.0.0", [self.OLD]))
        self.assertEqual(dep_bump.render_pin(pending, "51.0.1", ["1" * 64]),
                         f"Cryptography[ssh]==51.0.1 --hash=sha256:{'1' * 64}  # pinned")
        self.assertTrue(dep_bump.is_requirements_file("requirements-dev.txt"))
        self.assertTrue(dep_bump.is_requirements_file("requirements.in"))
        self.assertFalse(dep_bump.is_requirements_file("README.txt"))

    def test_hashes_follow_the_platforms(self):
        get = self.pypi()
        line = f"cryptography==47.0.0 --hash=sha256:{self.OLD} --hash=sha256:{self.SDIST}"
        self.assertEqual(dep_bump.newest_release(self.pin(line), get),
                         ("51.0.1", ["1" * 64, "2" * 64]))
        # An old hash with no counterpart (Windows wheel): list every file.
        line = f"cryptography==47.0.0 --hash=sha256:{'c' * 64}"
        self.assertEqual(dep_bump.newest_release(self.pin(line), get)[1],
                         ["1" * 64, "2" * 64, "3" * 64])
        self.assertEqual(dep_bump.newest_release(self.pin("cryptography==47.0.0"), get),
                         ("51.0.1", []))

    def test_no_release_new_enough_or_no_pypi(self):
        self.assertIsNone(dep_bump.newest_release(self.pin("cryptography==46.0.0"),
                                                  self.pypi("47.0.1")))

        def offline(url):
            raise urllib.error.URLError("no network")
        self.assertIsNone(dep_bump.newest_release(self.pin("cryptography==47.0.0"), offline))


class CargoBumpTest(InRepo):
    MANIFEST = [
        "[package]",
        'name = "x"',
        "[dependencies]",
        '# rustls = { version = "1", features = ["ring"] }',
        'rustls = { version = "0.23", default-features = false, features = ["ring", "std"] }',
        'tokio = { version = "1", features = ["ring"] }',
        "[dev-dependencies]",
        'rustls = { version = "0.23", default-features = false, features = ["ring"] }',
        "[target.'cfg(unix)'.dependencies.rustls]",
        "features = ['std', 'ring']",
    ]

    def test_manifest_changes(self):
        self.assertEqual(cargo_bump.manifest_changes(self.MANIFEST), [
            (4, 'rustls = { version = "0.23", default-features = false, '
                'features = ["aws_lc_rs", "std"] }'),
            (9, "features = ['std', 'aws_lc_rs']")])

    def test_both_providers_keep_only_aws_lc_rs(self):
        self.assertEqual(cargo_bump._switch_features('"ring", "aws_lc_rs"'), '"aws_lc_rs"')
        self.assertEqual(cargo_bump._switch_features('"aws_lc_rs", "ring"'), '"aws_lc_rs"')
        self.assertIsNone(cargo_bump._switch_features('"std", "tls12"'))

    def test_source_changes(self):
        self.assertEqual(cargo_bump.source_changes([
            "    Arc::new(rustls::crypto::ring::default_provider())",
            "// rustls::crypto::ring in a comment",
            "use rustls::crypto::ring;  // was rustls::crypto::ring",
            "let d = ring::digest::digest(&ring::digest::SHA256, b\"x\");",
        ]), [(0, "    Arc::new(rustls::crypto::aws_lc_rs::default_provider())"),
             (2, "use rustls::crypto::aws_lc_rs;  // was rustls::crypto::ring")])

    def test_rust_image(self):
        lines = ["ARG PQASSAY_BASE_REGISTRY=mirror.gcr.io/library",
                 "FROM ${PQASSAY_BASE_REGISTRY}/rust:1.100.1@sha256:" + "a" * 64 + " AS build",
                 "FROM gcr.io/distroless/cc"]
        self.assertEqual(cargo_bump.rust_image(lines, ["r1", "r2"]),
                         ["r1/rust:1.100.1@sha256:" + "a" * 64, "r2/rust:1.100.1@sha256:" + "a" * 64])
        self.assertEqual(cargo_bump.rust_image(["FROM golang:1.27 AS build"], ["r1"]), [])

    def test_lock_hunks_rebuild_the_new_file(self):
        old = ["a", "b", "c", "d", "e", "f"]
        for new in (["X", "a", "b", "c", "y", "y", "d", "d", "e", "f", "f"], ["b", "c", "Z"],
                    ["a", "b", "c", "d", "e", "f", "g"]):
            with self.subTest(new=new):
                hunks = cargo_bump.lock_hunks(old, new)
                lines = list(old)
                previous_end = 0
                for start, end, was, now in sorted(hunks):
                    self.assertGreater(start, previous_end)  # disjoint ranges
                    self.assertEqual(lines[start - 1:end], was)
                    previous_end = end
                for start, end, was, now in sorted(hunks, reverse=True):
                    lines[start - 1:end] = now
                self.assertEqual(lines, new)

    def propose(self, resolver):
        key = "rust-rustls-server-broken-ring"
        calls = []

        def run_checks(cfg, suffix):
            calls.append(cfg)
            return failed_result({cid: "pass" for cid in EXAMPLES[key]["checks"]})
        fixes = autofix.propose(example_config(key), failed_result(EXAMPLES[key]["checks"]),
                                run_checks, resolve_cargo_lock=resolver)
        return fixes, calls

    def test_the_switch_is_verified_with_the_regenerated_lock(self):
        lock = Path("examples/rust-rustls-server-broken-ring/Cargo.lock").read_text().splitlines()
        seen = {}

        def resolver(pending, edits):
            seen.update(pending=pending, edits=edits)
            return lock[:3] + ["[[package]]", 'name = "aws-lc-rs"', ""] + lock[3:]
        fixes, calls = self.propose(resolver)
        self.assertEqual(fixes["status"], "verified")
        self.assertEqual(len(calls), 1)
        self.assertEqual(seen["pending"]["manifest"],
                         "examples/rust-rustls-server-broken-ring/Cargo.toml")
        self.assertTrue(seen["pending"]["images"][0].startswith(pqassay.BASE_REGISTRIES[0] + "/rust:"))
        [(line, new)] = seen["edits"]
        self.assertIn('"aws_lc_rs"', new)
        templates = {c["template"] for c in fixes["changes"]}
        self.assertEqual(templates, cargo_bump.TEMPLATES)
        self.assertIn('+name = "aws-lc-rs"', fixes["patch"])

    def test_report_groups_the_lock_hunks(self):
        lock = Path("examples/rust-rustls-server-broken-ring/Cargo.lock").read_text().splitlines()
        new = lock[:3] + ["[[package]]", 'name = "a"', ""] + lock[3:10] + ["x"] + lock[10:]
        fixes, _ = self.propose(lambda pending, edits: new)
        report = "\n".join(autofix.render(fixes))
        self.assertEqual(report.count("Cargo.lock` "), 1)
        self.assertIn("Cargo.lock` lines 3 and 10:", report)

    def test_no_lock_means_no_switch(self):
        fixes, calls = self.propose(lambda pending, edits: None)
        self.assertEqual(calls, [])
        self.assertEqual(fixes["status"], "none")
        self.assertIn("could not regenerate the lock file", fixes["message"])


class SuggestTest(unittest.TestCase):
    CHANGE = {"path": "conf/nginx.conf", "start_line": 3, "end_line": 3,
              "old": ["ssl_ecdh_curve X25519;"], "new": ['ssl_ecdh_curve "x ``` y";'],
              "template": "nginx-ssl-ecdh-curve", "explanation": "why"}

    def result(self, **change):
        return {"overall": "fail", "fixes": {"status": "verified",
                                             "changes": [{**self.CHANGE, **change}]}}

    def test_only_verified_fixes_with_safe_paths(self):
        self.assertEqual(len(suggest.valid_changes(self.result())), 1)
        for bad in ({"path": "/etc/passwd"}, {"path": "a/../../b"}, {"path": "a\\b"},
                    {"start_line": 0}, {"end_line": 1}, {"new": "text"}):
            with self.subTest(bad=bad):
                self.assertEqual(suggest.valid_changes(self.result(**bad)), [])
        unverified = self.result()
        unverified["fixes"]["status"] = "not-verified"
        self.assertEqual(suggest.valid_changes(unverified), [])

    def test_generated_files_are_not_suggested(self):
        result = self.result()
        lock = {**self.CHANGE, "path": "app/Cargo.lock", "template": "cargo-lock-aws-lc-rs"}
        # Lock hunks first and more than the cap: the real suggestion still goes through.
        result["fixes"]["changes"] = [lock] * 9 + result["fixes"]["changes"]
        self.assertEqual([c["path"] for c in suggest.valid_changes(result)], ["conf/nginx.conf"])
        self.assertEqual(suggest.generated_files(result), ["Cargo.lock"])
        out = self.run_main(result, lambda method, url, token, body=None:
                            [] if method == "GET" else {})
        self.assertTrue(any("regenerates Cargo.lock" in line for line in out))

    def test_suggestion_fence_is_longer_than_any_backtick_run(self):
        body = suggest.suggestion_body(self.CHANGE)
        self.assertTrue(body.startswith(suggest.MARKER_PREFIX))
        self.assertIn("\n````suggestion\nssl_ecdh_curve \"x ``` y\";\n````\n", body)

    def run_main(self, result, api):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "result.json"
            path.write_text(json.dumps(result))
            env = {"GITHUB_TOKEN": "t", "GITHUB_REPOSITORY": "o/r", "PR_NUMBER": "5",
                   "HEAD_SHA": "a" * 40}
            with mock.patch.dict(os.environ, env), mock.patch.object(suggest.comment, "api", api), \
                    mock.patch("builtins.print") as printed:
                self.assertEqual(suggest.main(["suggest.py", str(path)]), 0)
            return [" ".join(map(str, c.args)) for c in printed.call_args_list]

    def test_posts_once_and_skips_duplicates(self):
        posted = []

        def api(method, url, token, body=None):
            if method == "GET":
                return [] if "page=2" in url else [{"body": marker + "\nold"} for marker in seen]
            posted.append((url, body))
            return {}
        seen = []
        self.run_main(self.result(), api)
        self.assertEqual(len(posted), 1)
        url, body = posted[0]
        self.assertTrue(url.endswith("/repos/o/r/pulls/5/comments"))
        self.assertEqual((body["path"], body["line"], body["side"], body["commit_id"]),
                         ("conf/nginx.conf", 3, "RIGHT", "a" * 40))
        self.assertNotIn("start_line", body)
        seen.append(suggest.marker(self.CHANGE))
        self.run_main(self.result(), api)
        self.assertEqual(len(posted), 1)

    def test_line_outside_the_diff_is_a_notice(self):
        def api(method, url, token, body=None):
            if method == "GET":
                return []
            raise urllib.error.HTTPError(url, 422, "Unprocessable", {}, None)
        out = self.run_main(self.result(path="x\n::set-output name=a::b"), api)
        self.assertTrue(any("not part of this pull request's diff" in line for line in out))
        self.assertFalse(any("\n::" in line for line in out))

    def test_multi_line_range(self):
        posted = []

        def api(method, url, token, body=None):
            if method == "GET":
                return []
            posted.append(body)
            return {}
        self.run_main(self.result(start_line=2, end_line=4), api)
        self.assertEqual((posted[0]["start_line"], posted[0]["line"]), (2, 4))


class ForkCommentTest(unittest.TestCase):
    def test_verified_fix_is_mentioned_without_any_text_from_the_artifact(self):
        result = {"overall": "fail", "checks": [{"id": "server.interop", "status": "fail"}],
                  "fixes": {"status": "verified", "patch": "@someone evil"}}
        status = fork_comment.fix_status(result)
        overall, pairs = fork_comment.checked_values(result)
        body = fork_comment.render(overall, pairs, "https://example.invalid/run", status)
        self.assertIn("verified it by rebuilding", body)
        self.assertNotIn("evil", body)
        result["fixes"]["status"] = "bogus"
        self.assertIsNone(fork_comment.fix_status(result))


if __name__ == "__main__":
    unittest.main()
