import contextlib
import io
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import scan_certs


class CertificateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        cls.directory = Path(cls.temp.name)
        cls.make_cert("root256", "prime256v1", ca=True)
        cls.make_cert("root384", "secp384r1", ca=True)
        cls.make_cert("intermediate", "prime256v1", ca=True, issuer="root384")
        cls.make_cert("leaf256", "prime256v1", issuer="root384")
        cls.make_cert("leaf384", "secp384r1", issuer="root384")
        cls.make_cert("signed_by_256", "secp384r1", issuer="root256")
        cls.make_cert("both256", "prime256v1", issuer="root256")
        cls.make_cert("via_intermediate", "secp384r1", issuer="intermediate")

    @classmethod
    def run_openssl(cls, *args):
        subprocess.run(["openssl", *args], cwd=cls.directory, check=True,
                       capture_output=True, timeout=10)

    @classmethod
    def make_cert(cls, name, curve, ca=False, issuer=None):
        extensions = (
            "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
            if ca else
            "basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
            "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:scanner.test\n"
        )
        cls.run_openssl(
            "req", "-new", "-newkey", "ec", "-pkeyopt", f"ec_paramgen_curve:{curve}",
            "-noenc", "-keyout", f"{name}.key", "-out", f"{name}.csr",
            "-subj", f"/CN={name}",
        )
        (cls.directory / f"{name}.ext").write_text(
            extensions + "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n"
        )
        signer = (["-CA", f"{issuer}.pem", "-CAkey", f"{issuer}.key", "-CAcreateserial"]
                  if issuer else ["-signkey", f"{name}.key"])
        cls.run_openssl(
            "x509", "-req", "-in", f"{name}.csr", *signer, "-days", "1",
            "-extfile", f"{name}.ext", "-out", f"{name}.pem",
        )

    def info(self, name):
        pem = (self.directory / f"{name}.pem").read_text()
        return scan_certs.certificate_info(ssl.PEM_cert_to_DER_cert(pem))

    def test_root_has_priority_over_other_hits(self):
        self.assertEqual(scan_certs.classify([self.info("both256"), self.info("root256")]),
                         scan_certs.CATEGORIES[0])

    def test_leaf_hit(self):
        self.assertEqual(scan_certs.classify([self.info("leaf256"), self.info("root384")]),
                         scan_certs.CATEGORIES[1])

    def test_intermediate_hit(self):
        chain = [self.info(name) for name in ("via_intermediate", "intermediate", "root384")]
        self.assertEqual(scan_certs.classify(chain), scan_certs.CATEGORIES[1])

    def test_no_hit(self):
        self.assertEqual(scan_certs.classify([self.info("leaf384"), self.info("root384")]),
                         scan_certs.CATEGORIES[2])

    def test_signing_curve_does_not_change_subject_key_curve(self):
        self.assertFalse(self.info("signed_by_256")["p256"])
        self.assertTrue(self.info("root256")["p256"])

    def test_missing_root_is_not_classified_as_absent(self):
        with self.assertRaisesRegex(ValueError, "Root CA"):
            scan_certs.classify([self.info("via_intermediate"), self.info("intermediate")])
        with self.assertRaises(ValueError):
            scan_certs.classify([])

    def test_verified_chain_includes_root_omitted_by_server(self):
        # Exchange TLS records in memory: no network permission is needed.
        server_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_context.load_cert_chain(self.directory / "signed_by_256.pem",
                                       self.directory / "signed_by_256.key")
        client_context = ssl.create_default_context(cafile=str(self.directory / "root256.pem"))
        client_context.verify_flags &= ~ssl.VERIFY_X509_PARTIAL_CHAIN
        client_in, client_out, server_in, server_out = (ssl.MemoryBIO() for _ in range(4))
        client = client_context.wrap_bio(client_in, client_out, server_hostname="scanner.test")
        server = server_context.wrap_bio(server_in, server_out, server_side=True)
        done = set()
        for _ in range(20):
            for connection in (client, server):
                try:
                    connection.do_handshake()
                    done.add(connection)
                except ssl.SSLWantReadError:
                    pass
            server_in.write(client_out.read())
            client_in.write(server_out.read())
            if len(done) == 2:
                break
        self.assertEqual(len(done), 2)
        self.assertEqual(len(client.get_unverified_chain()), 1)
        verified = client.get_verified_chain()
        self.assertEqual(len(verified), 2)
        self.assertEqual(scan_certs.classify([scan_certs.certificate_info(c) for c in verified]),
                         scan_certs.CATEGORIES[0])

    def test_scan_failure_is_separate_from_three_categories(self):
        target_list = self.directory / "urls.txt"
        target_list.write_text("\ufeff# List\r\ngood.test\r\nbad.test\r\ngood.test")
        def fake_scan(target):
            if target == "bad.test":
                raise ssl.SSLCertVerificationError("Test error")
            return scan_certs.CATEGORIES[2], []
        output = io.StringIO()
        with patch.object(scan_certs, "scan", side_effect=fake_scan) as mocked:
            with contextlib.redirect_stdout(output):
                self.assertEqual(scan_certs.main([str(target_list)]), 1)
        self.assertEqual(mocked.call_count, 2)
        self.assertIn("prime256v1 not in use (1)", output.getvalue())
        self.assertIn("Unclassified / Errors (1)", output.getvalue())


if __name__ == "__main__":
    unittest.main()
