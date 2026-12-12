"""Secret masking at ingest and vendor-attribution checks that resist look-alike spellings."""

from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "postmortem"))

from build_report import check_guards  # noqa: E402
from edr_fields import MASK, redact  # noqa: E402


class SecretMasking(unittest.TestCase):
    def test_command_line_secrets_are_masked(self):
        cases = {
            r"net use \\srv\c$ /user:corp\bob Hunter2!": "Hunter2!",  # trufflehog:ignore
            "mysql -u root -pS3cret db": "S3cret",  # trufflehog:ignore
            'ConvertTo-SecureString "P@ss1" -AsPlainText -Force': "P@ss1",  # trufflehog:ignore
            "Cookie: session=abc123; theme=dark": "abc123",
            "Set-Cookie: sid=zz9": "zz9",
        }
        for text, secret in cases.items():
            with self.subTest(text=text):
                masked = redact(text)
                self.assertNotIn(secret, masked)
                self.assertIn(MASK, masked)

    def test_ordinary_command_lines_are_unchanged(self):
        for text in (r"net use Z: \\srv\share /user:bob /persistent:no", "tar -pxf archive.tar",
                     "ConvertTo-SecureString $encrypted", r"C:\Users\x\AppData\cookies.txt"):
            with self.subTest(text=text):
                self.assertEqual(redact(text), text)

    def test_short_flags_and_prose_are_not_masked(self):
        for text in ("/usr/sbin/dnsmasq -x /run/dnsmasq/dnsmasq.pid -u dnsmasq -7 /etc/dnsmasq.d",
                     "wget -U 'Mozilla/5.0' https://example.com/a", r"/sbin/agetty -o -p -- \u --noclear tty1",
                     "nsenter -t 1 -m -u -U -i -n -p", "mkdir -p /var/lib/app", "ssh -p 2222 admin@host",
                     r"psexec \\host -u corp\bob cmd", "scp -P 22 a b", "unzip -p a.zip f.txt",
                     "docker run -u 1000:1000 img", "Basic settings.", "Bearer token", "net user bob /add",
                     "net user /domain"):
            with self.subTest(text=text):
                self.assertEqual(redact(text), text)

    def test_tool_specific_passwords_and_keys_are_masked(self):
        cases = {
            "7z x a.7z -pS3cret": "S3cret",  # trufflehog:ignore
            "net user bob P@ssw0rd /add": "P@ssw0rd",  # trufflehog:ignore
            "aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE": "AKIAIOSFODNN7EXAMPLE",  # trufflehog:ignore
            r"psexec \\host -u corp\bob -p Hunter2 cmd": "Hunter2",  # trufflehog:ignore
            "sshpass -p hunter2pass ssh host": "hunter2pass",  # trufflehog:ignore
            "zip -P zipsecret a.zip f": "zipsecret",  # trufflehog:ignore
            "xfreerdp /v:host /u:bob /p:RdpPass1": "RdpPass1",  # trufflehog:ignore
            "curl -U proxyuser:pxpass https://example.com": "pxpass",  # trufflehog:ignore
            "bearer eyJhbGciOi.eyJzdWIi.c2ln": "eyJhbGciOi",
        }
        for text, secret in cases.items():
            with self.subTest(text=text):
                masked = redact(text)
                self.assertNotIn(secret, masked)
                self.assertIn(MASK, masked)

    def test_cookie_keys_are_masked_in_structured_rows(self):
        row = redact({"Cookie": "abc", "cookie_count": 3})
        self.assertEqual(row, {"Cookie": MASK, "cookie_count": 3})


class VendorAttribution(unittest.TestCase):
    def test_look_alike_spellings_of_a_vendor_claim_are_blocked(self):
        for text in ("Prepared by Sentinel One", "Prepared by Sentinel-One",
                     "Prepared by Sentinel\u200bOne", "Prepared by \uff33entinelOne"):
            with self.subTest(text=text), self.assertRaisesRegex(ValueError, "authorship"):
                check_guards(text)

    def test_look_alike_vendor_identity_in_metadata_is_blocked(self):
        with self.assertRaisesRegex(ValueError, "report.organization"):
            check_guards("", metadata={"organization": "Sentinel\u00adOne"})

    def test_customer_data_is_published_as_collected(self):
        text = r"User CORP\jdoe (jdoe@example.com) ran C:\Users\jdoe\run.ps1 on host fin-ws-01."
        self.assertEqual(check_guards(text), [])

    def test_product_references_stay_allowed(self):
        self.assertEqual(check_guards("The SentinelOne agent recorded the process."), [])


if __name__ == "__main__":
    unittest.main()
