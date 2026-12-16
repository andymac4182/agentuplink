"""Offline tests for the bounded HTTP production smoke checker."""

from __future__ import annotations

from io import BytesIO, StringIO
import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
from subprocess import CompletedProcess


SCRIPT = Path(__file__).with_name("http-production-check.py").resolve()
SPEC = importlib.util.spec_from_file_location("http_production_check", SCRIPT)
assert SPEC and SPEC.loader
check = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = check
SPEC.loader.exec_module(check)


SERVICE = "88888888-8888-4888-8888-888888888888"
GROUP = "77777777-7777-4777-8777-777777777777"
EXITS = (
    "33333333-3333-4333-8333-333333333333",
    "44444444-4444-4444-8444-444444444444",
)


def config() -> check.CheckConfig:
    return check.CheckConfig(
        origin="https://relay.example.test",
        path=check.DEFAULT_PATH,
        service_id=SERVICE,
        group_id=GROUP,
        exit_node_ids=EXITS,
    )


class HttpProductionCheckTests(unittest.TestCase):
    def test_origin_validation_is_bare_https_only(self) -> None:
        self.assertEqual(
            check.validate_origin("https://relay.example.test/"),
            "https://relay.example.test",
        )
        self.assertEqual(
            check.validate_origin("https://relay.example.test:8443"),
            "https://relay.example.test:8443",
        )
        self.assertEqual(check.validate_origin("https://[::1]"), "https://[::1]")
        self.assertEqual(
            check.validate_origin("https://[2001:db8::1]:9443"),
            "https://[2001:db8::1]:9443",
        )
        for value in (
            "http://relay.example.test",
            "https://relay.example.test/path",
            "https://relay.example.test?x=1",
            "https://user@relay.example.test",
            "https://relay example.test",
            "https://relay.example.test:0",
            "https://relay.example.test:65536",
            "https://-relay.example.test",
            "https://relay..test",
            "https://127.1",
            "https://a:443\n",
            "https://[::1]badname",
            "https://bad--name-.test",
            "https://" + "x" * 64 + ".test",
        ):
            with self.subTest(value=value), self.assertRaises(check.CheckError):
                check.validate_origin(value)

    def test_path_is_the_fixed_read_only_status_set(self) -> None:
        for value in ("/status", "/status?detail=1"):
            self.assertEqual(check.validate_path(value), value)
        for value in (
            "/",
            "/readyz",
            "/status?detail=2",
            "https://other.example/status",
            "/status/../secret",
            "/status\r\nX-Leak: value",
        ):
            with self.subTest(value=value), self.assertRaises(check.CheckError):
                check.validate_path(value)

    def test_uuid_members_are_canonical_non_nil_and_unique(self) -> None:
        self.assertEqual(check.validate_uuid(EXITS[0].upper()), EXITS[0])
        with self.assertRaises(check.CheckError):
            check.validate_uuid("00000000-0000-0000-0000-000000000000")
        with self.assertRaises(check.CheckError):
            check.config_from_args(
                type(
                    "Args",
                    (),
                    {
                        "origin": "https://relay.example.test",
                        "path": check.DEFAULT_PATH,
                        "service_id": SERVICE,
                        "group_id": GROUP,
                        "exit_node_id": [EXITS[0], EXITS[0]],
                        "ca": None,
                    },
                )()
            )

    def test_token_is_bounded_and_never_needed_as_an_argument(self) -> None:
        self.assertEqual(check.read_token(BytesIO(b"synthetic.token\n")), "synthetic.token")
        self.assertEqual(check.read_token(StringIO("synthetic.token\n")), "synthetic.token")
        for data in (b"\n", b"token with spaces\n", b"token\r\nextra\n"):
            with self.subTest(data=data), self.assertRaises(check.CheckError):
                check.read_token(BytesIO(data))
        with self.assertRaises(check.CheckError):
            check.read_token(BytesIO(b"a" * (check.MAX_TOKEN_BYTES + 1)))

    def test_curl_arguments_require_strict_tls_and_contain_no_token(self) -> None:
        args = check._curl_args(
            "/usr/bin/curl",
            config(),
            check.GROUP_HEADER,
            GROUP,
            True,
        )
        self.assertIn("--tlsv1.3", args)
        self.assertIn("--tls-max", args)
        self.assertIn("1.3", args)
        self.assertIn("--curves", args)
        self.assertIn(check.HYBRID_GROUP, args)
        self.assertIn("--retry", args)
        self.assertIn("0", args)
        self.assertIn("--max-redirs", args)
        self.assertNotIn("--location", args)
        self.assertNotIn("synthetic.token", args)
        self.assertIn("@-", args)

    def test_strict_curl_preflight(self) -> None:
        options = b"--curves --tlsv1.3 --tls-max --proto --proto-redir --max-redirs --write-out --max-filesize"
        modern = b"curl 8.4.0 (test) libcurl/8.4.0 OpenSSL/3.5.0"
        for version, help_text, accepted in (
            (modern, options, True),
            (modern.replace(b"8.4.0", b"8.3.0"), options, False),
            (modern.replace(b"3.5.0", b"3.4.2"), options, False),
            (modern.replace(b"OpenSSL", b"LibreSSL"), options, False),
            (modern, options.replace(b"--curves", b""), False),
        ):
            results = [CompletedProcess([], 0, s) for s in (version, help_text)]
            with self.subTest(version=version), patch.object(check.subprocess, "run", side_effect=results):
                if accepted:
                    self.assertEqual(check.check_curl_capability("/fixture"), "/fixture")
                else:
                    with self.assertRaises(check.CheckError):
                        check.check_curl_capability("/fixture")

    def test_curl_only_passes_authorization_on_stdin(self) -> None:
        statuses = [CompletedProcess([], 0, code) for code in (b"401", b"200", b"200", b"200")]
        with patch.dict(check.os.environ, SSLKEYLOGFILE="/unused"), patch.object(
            check.subprocess, "run", side_effect=statuses
        ) as run:
            check.run_smoke(config(), "synthetic.token", curl_path="/fixture")
        self.assertEqual(run.call_count, 4)
        for i, call in enumerate(run.call_args_list):
            args = call.args[0]
            self.assertEqual(args[0:2], ["/fixture", "-q"])
            self.assertNotIn("synthetic.token", " ".join(args))
            self.assertNotIn("SSLKEYLOGFILE", call.kwargs["env"])
            self.assertEqual("@-" in args, i != 0)
            self.assertEqual(call.kwargs["input"], b"Authorization: Bearer synthetic.token\n" if i else b"")
            self.assertEqual(args[args.index("--max-filesize") + 1], "65536")
            self.assertTrue(call.kwargs["check"])

    def test_unexpected_process_output_never_reaches_operator(self) -> None:
        with patch.object(check.subprocess, "run", return_value=CompletedProcess([], 0, b"401 body")):
            with self.assertRaises(check.CheckError) as error:
                check.run_smoke(config(), "synthetic.token", curl_path="/fixture")
        self.assertEqual(error.exception.code, "unauthenticated-transport")

    def test_simulated_gets_cover_group_and_every_direct_member_once(self) -> None:
        calls: list[dict[str, object]] = []
        statuses = iter((401, 200, 200, 200))

        def simulated_get(**kwargs: object) -> int:
            calls.append(kwargs)
            return next(statuses)

        check.run_smoke(config(), "synthetic.token", status_getter=simulated_get)
        self.assertEqual(len(calls), 4)
        self.assertEqual(calls[0]["selector_header"], check.GROUP_HEADER)
        self.assertIsNone(calls[0]["token"])
        self.assertEqual(calls[1]["selector_header"], check.GROUP_HEADER)
        self.assertEqual(calls[1]["selector_id"], GROUP)
        self.assertEqual(
            [call["selector_id"] for call in calls[2:]],
            list(EXITS),
        )
        self.assertTrue(all(call["token"] == "synthetic.token" for call in calls[1:]))

    def test_redirect_or_wrong_status_fails_without_retry(self) -> None:
        calls: list[dict[str, object]] = []

        def simulated_get(**kwargs: object) -> int:
            calls.append(kwargs)
            return 302

        with self.assertRaises(check.CheckError) as raised:
            check.run_smoke(config(), "synthetic.token", status_getter=simulated_get)
        self.assertEqual(raised.exception.code, "unauthenticated-refusal")
        self.assertEqual(len(calls), 1)

    def test_simulated_exception_is_redacted_to_a_stage_code(self) -> None:
        secret = "https://relay.example.test/secret"

        def simulated_get(**_kwargs: object) -> int:
            raise RuntimeError(secret)

        with self.assertRaises(check.CheckError) as raised:
            check.run_smoke(config(), "synthetic.token", status_getter=simulated_get)
        self.assertEqual(raised.exception.code, "unauthenticated-transport")
        self.assertNotIn(secret, str(raised.exception))

    def test_main_invalid_arguments_do_not_echo_values(self) -> None:
        secret = "https://private.example.test"
        output = StringIO()
        errors = StringIO()
        result = check.main(
            [
                "--origin",
                secret,
                "--path",
                "/not-safe",
                "--service-id",
                SERVICE,
                "--group-id",
                GROUP,
                "--exit-node-id",
                EXITS[0],
            ],
            stdin=StringIO("synthetic.token\n"),
            stdout=output,
            stderr=errors,
        )
        self.assertEqual(result, 2)
        self.assertNotIn(secret, errors.getvalue())
        self.assertNotIn(SERVICE, errors.getvalue())
        self.assertNotIn("synthetic.token", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
