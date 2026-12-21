import importlib.util
import os
import ssl
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock


REPO_ROOT = Path(__file__).resolve().parent.parent
VERIFY_SCRIPT = REPO_ROOT / ".github" / "scripts" / "verify_attestation.py"
SPEC_FILE = REPO_ROOT / "BridgePatcher-GUI.spec"


def _load_attestation_standalone():
    spec = importlib.util.spec_from_file_location("verify_attestation", VERIFY_SCRIPT)
    helper = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(helper)
    return helper.load_attestation()


class TestAttestationSslCaBundle(unittest.TestCase):
    def setUp(self):
        self.att = _load_attestation_standalone()
        self.att._verifier = None
        self._saved_env = {
            k: os.environ.get(k)
            for k in ("SSL_CERT_FILE", "SSL_CERT_DIR")
        }
        os.environ.pop("SSL_CERT_FILE", None)
        os.environ.pop("SSL_CERT_DIR", None)

    def tearDown(self):
        self.att._verifier = None
        for k, v in self._saved_env.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def _fake_certifi(self, path: str):
        mod = types.ModuleType("certifi")
        mod.where = lambda: path
        return mod

    def test_frozen_sets_ssl_cert_file_and_restores_env(self):
        with tempfile.NamedTemporaryFile() as pem:
            fake_certifi = self._fake_certifi(pem.name)
            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                with self.att._ssl_ca_bundle():
                    self.assertEqual(os.environ.get("SSL_CERT_FILE"), pem.name)
            self.assertNotIn("SSL_CERT_FILE", os.environ)

    def test_unfrozen_missing_default_store_uses_certifi(self):
        empty_paths = ssl.DefaultVerifyPaths(
            cafile=None,
            capath=None,
            openssl_cafile_env="SSL_CERT_FILE",
            openssl_cafile="/nonexistent/cert.pem",
            openssl_capath_env="SSL_CERT_DIR",
            openssl_capath="/nonexistent/certs",
        )
        with tempfile.NamedTemporaryFile() as pem:
            fake_certifi = self._fake_certifi(pem.name)
            with mock.patch.object(ssl, "get_default_verify_paths", return_value=empty_paths), \
                 mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                with self.att._ssl_ca_bundle():
                    self.assertEqual(os.environ.get("SSL_CERT_FILE"), pem.name)
            self.assertNotIn("SSL_CERT_FILE", os.environ)

    def test_unfrozen_empty_capath_dir_falls_back_to_certifi(self):
        with tempfile.TemporaryDirectory() as empty_dir, \
             tempfile.NamedTemporaryFile() as pem:
            paths = ssl.DefaultVerifyPaths(
                cafile=None,
                capath=empty_dir,
                openssl_cafile_env="SSL_CERT_FILE",
                openssl_cafile="/nonexistent/cert.pem",
                openssl_capath_env="SSL_CERT_DIR",
                openssl_capath=empty_dir,
            )
            fake_certifi = self._fake_certifi(pem.name)
            with mock.patch.object(ssl, "get_default_verify_paths", return_value=paths), \
                 mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                with self.att._ssl_ca_bundle():
                    self.assertEqual(os.environ.get("SSL_CERT_FILE"), pem.name)
            self.assertNotIn("SSL_CERT_FILE", os.environ)

    def test_unfrozen_valid_default_cafile_keeps_env_untouched(self):
        with tempfile.NamedTemporaryFile() as sys_pem, \
             tempfile.NamedTemporaryFile() as certifi_pem:
            paths = ssl.DefaultVerifyPaths(
                cafile=sys_pem.name,
                capath=None,
                openssl_cafile_env="SSL_CERT_FILE",
                openssl_cafile=sys_pem.name,
                openssl_capath_env="SSL_CERT_DIR",
                openssl_capath="/nonexistent/certs",
            )
            fake_certifi = self._fake_certifi(certifi_pem.name)
            with mock.patch.object(ssl, "get_default_verify_paths", return_value=paths), \
                 mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                with self.att._ssl_ca_bundle():
                    self.assertNotIn("SSL_CERT_FILE", os.environ)

    def test_respects_existing_ssl_cert_file_even_when_frozen(self):
        os.environ["SSL_CERT_FILE"] = "/custom/ca.pem"
        with tempfile.NamedTemporaryFile() as pem:
            fake_certifi = self._fake_certifi(pem.name)
            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                with self.att._ssl_ca_bundle():
                    self.assertEqual(os.environ.get("SSL_CERT_FILE"), "/custom/ca.pem")
        self.assertEqual(os.environ.get("SSL_CERT_FILE"), "/custom/ca.pem")

    def test_respects_existing_ssl_cert_dir_even_when_frozen(self):
        os.environ["SSL_CERT_DIR"] = "/custom/certs"
        with tempfile.NamedTemporaryFile() as pem:
            fake_certifi = self._fake_certifi(pem.name)
            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                with self.att._ssl_ca_bundle():
                    self.assertNotIn("SSL_CERT_FILE", os.environ)

    def test_missing_certifi_bundle_degrades_cleanly(self):
        fake_certifi = self._fake_certifi("/nonexistent/cacert.pem")
        with mock.patch.object(sys, "frozen", True, create=True), \
             mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
            with self.att._ssl_ca_bundle():
                self.assertNotIn("SSL_CERT_FILE", os.environ)

    def test_production_verifier_uses_bundle_and_restores_on_fallback(self):
        seen_calls = []

        class FakeSigstoreError(Exception):
            pass

        class FakeVerifier:
            @classmethod
            def production(cls, *, offline=False):
                seen_calls.append((offline, os.environ.get("SSL_CERT_FILE")))
                if not offline:
                    raise FakeSigstoreError("transient tuf error")
                return "offline-verifier"

        sigstore_pkg = types.ModuleType("sigstore")
        sigstore_errors = types.ModuleType("sigstore.errors")
        sigstore_errors.Error = FakeSigstoreError
        sigstore_verify = types.ModuleType("sigstore.verify")
        sigstore_verify.Verifier = FakeVerifier

        with tempfile.NamedTemporaryFile() as pem:
            fake_certifi = self._fake_certifi(pem.name)
            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.dict(sys.modules, {
                     "certifi": fake_certifi,
                     "sigstore": sigstore_pkg,
                     "sigstore.errors": sigstore_errors,
                     "sigstore.verify": sigstore_verify,
                 }):
                verifier = self.att._production_verifier()
                self.assertEqual(verifier, "offline-verifier")
                self.assertEqual(self.att._production_verifier(), "offline-verifier")
                self.assertEqual(seen_calls, [
                    (False, pem.name),
                    (True, None),
                ])
            self.assertNotIn("SSL_CERT_FILE", os.environ)

    def test_unfrozen_valid_capath_dir_keeps_env_untouched(self):
        with tempfile.TemporaryDirectory() as cert_dir, \
             tempfile.NamedTemporaryFile() as certifi_pem:
            (Path(cert_dir) / "root.pem").write_text("dummy", encoding="utf-8")
            paths = ssl.DefaultVerifyPaths(
                cafile=None,
                capath=cert_dir,
                openssl_cafile_env="SSL_CERT_FILE",
                openssl_cafile="/nonexistent/cert.pem",
                openssl_capath_env="SSL_CERT_DIR",
                openssl_capath=cert_dir,
            )
            fake_certifi = self._fake_certifi(certifi_pem.name)
            with mock.patch.object(ssl, "get_default_verify_paths", return_value=paths), \
                 mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                with self.att._ssl_ca_bundle():
                    self.assertNotIn("SSL_CERT_FILE", os.environ)

    def test_ssl_ca_bundle_restores_env_on_unexpected_exception(self):
        with tempfile.NamedTemporaryFile() as pem:
            fake_certifi = self._fake_certifi(pem.name)
            with mock.patch.object(sys, "frozen", True, create=True), \
                 mock.patch.dict(sys.modules, {"certifi": fake_certifi}):
                with self.assertRaises(RuntimeError):
                    with self.att._ssl_ca_bundle():
                        self.assertEqual(os.environ.get("SSL_CERT_FILE"), pem.name)
                        raise RuntimeError("boom")
            self.assertNotIn("SSL_CERT_FILE", os.environ)

    def test_pyinstaller_spec_collects_certifi(self):
        spec_text = SPEC_FILE.read_text(encoding="utf-8")
        self.assertIn('collect_data_files("certifi")', spec_text)


if __name__ == "__main__":
    unittest.main()
