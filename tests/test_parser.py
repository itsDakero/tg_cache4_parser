import csv
import os
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import make_fixture as fx          # noqa: E402
import tg_cache4_parser as tg      # noqa: E402


class ParserTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.db = os.path.join(cls.tmp.name, "cache4.db")
        cls.expected = fx.build(cls.db)
        cls.hash_before = tg.sha256(cls.db)
        cls.out = os.path.join(cls.tmp.name, "out")
        tg.main([cls.db, "-o", cls.out])
        cls.rows, cls.users, cls.chats, cls.meta = tg.extract(cls.db)
        cls.by_mid = {r["mid"]: r for r in cls.rows}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_source_unchanged(self):
        self.assertEqual(tg.sha256(self.db), self.hash_before)
        self.assertTrue(self.meta["hash_unchanged"])

    def test_every_row_exported(self):
        self.assertEqual(len(self.rows), len(self.expected))

    def test_owner_detected(self):
        self.assertEqual(self.meta["owner_id"], fx.OWNER)

    def test_expected_values(self):
        for mid, exp in self.expected.items():
            r = self.by_mid[mid]
            with self.subTest(mid=mid):
                self.assertTrue(r["decode_status"].startswith(exp["status"]), r["decode_status"])
                self.assertTrue(r["sender_basis"].startswith(exp["basis"]), r["sender_basis"])
                if exp["status"] != "FAILED":
                    self.assertEqual(r["message_text"], exp["text"])
                    self.assertEqual(r["sender_id"], exp["sender"])

    def test_names(self):
        self.assertEqual(self.by_mid[1]["chat_name"], "Alice Example")
        self.assertEqual(self.by_mid[6]["chat_name"], "Test Group [basic group]")
        self.assertEqual(self.by_mid[6]["sender_name"], "Bob (@bobby)")

    def test_reply_edit_service(self):
        self.assertEqual(self.by_mid[3]["reply_to_mid_blob"], 2)
        self.assertEqual(self.by_mid[4]["edited_flag"], "Yes")
        self.assertIn("Phone call", self.by_mid[5]["service_action"])

    def test_failed_row_keeps_plain_columns(self):
        r = self.by_mid[9]
        self.assertEqual(r["chat_id"], fx.BOB)
        self.assertEqual(r["raw_timestamp"], 1780000080)
        self.assertEqual(r["direction"], "Received")

    def test_outputs_written(self):
        files = set(os.listdir(self.out))
        for f in ["telegram_messages.csv", "provenance.json", "output_hashes.txt",
                  f"chat_{fx.ALICE}.html", f"chat_minus{fx.GROUP}.html"]:
            self.assertIn(f, files)
        with open(os.path.join(self.out, "telegram_messages.csv"), encoding="utf-8-sig") as fh:
            self.assertEqual(len(list(csv.DictReader(fh))), len(self.expected))


if __name__ == "__main__":
    unittest.main()
