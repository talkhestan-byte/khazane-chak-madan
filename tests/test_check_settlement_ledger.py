import os
import sqlite3
import tempfile
import unittest
from datetime import datetime

# Build a legacy database before importing app: this exercises the additive migration.
_TMP = tempfile.TemporaryDirectory()
_DB = os.path.join(_TMP.name, "legacy.sqlite3")
os.environ["DATABASE_PATH"] = _DB
os.environ["APP_SECRET"] = "test-secret-" + ("x" * 60)
os.environ["INITIAL_MANAGER_PASSWORD"] = "Test-Manager-Password-123"
os.environ["INITIAL_ACCOUNTING_PASSWORD"] = "Test-Accounting-Password-123"
os.environ["INITIAL_SCALE_PASSWORD"] = "Test-Scale-Password-123"

legacy = sqlite3.connect(_DB)
legacy.execute("""CREATE TABLE account_entries(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    customer_id INTEGER NOT NULL,
    entry_type TEXT NOT NULL,
    amount INTEGER NOT NULL,
    payment_method TEXT DEFAULT '',
    check_id INTEGER UNIQUE,
    description TEXT DEFAULT '',
    entry_date TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    reversal_for_check_id INTEGER
)""")
legacy.execute("""INSERT INTO account_entries
    (customer_id,entry_type,amount,payment_method,check_id,description,entry_date,created_by,created_at)
    VALUES(1,'payment',1250,'check',77,'old receipt','2026-12-01','accounting','2026-12-01T10:00:00')""")
legacy.execute("""INSERT INTO account_entries
    (customer_id,entry_type,amount,payment_method,description,entry_date,created_by,created_at,reversal_for_check_id)
    VALUES(1,'charge',1250,'','old reversal','2026-12-02','accounting','2026-12-02T10:00:00',77)""")
legacy.commit()
legacy.close()

import app


class CheckSettlementLedgerTests(unittest.TestCase):
    def setUp(self):
        if self._testMethodName != "test_00_existing_rows_are_migrated_without_deletion":
            con = app.db()
            con.execute("DELETE FROM account_entries")
            con.commit()
            con.close()
        self.user = {"username": "accounting", "display_name": "حسابداری"}
        self.now = datetime.utcnow().isoformat(timespec="seconds")

    def test_00_existing_rows_are_migrated_without_deletion(self):
        con = app.db()
        cur = con.execute("""INSERT INTO checks
            (direction,sayad_id,amount,due_date,party_name,recipient_user,created_by,created_at,updated_at,check_type)
            VALUES('incoming','1234567890123456',2500,'2026-12-30','مشتری آزمون','accounting','accounting','2026-12-01','2026-12-01','normal')""")
        check_id = cur.lastrowid
        con.execute("""INSERT INTO account_entries
            (customer_id,entry_type,amount,payment_method,description,entry_date,created_by,created_at)
            VALUES(1,'payment',2500,'check','سند اصلاحی وصول چک 1234567890123456؛ دلیل: آزمون','2026-12-02','accounting','2026-12-02T10:00:00')""")
        con.commit()
        con.close()
        app.init_db()
        con = app.db()
        rows = con.execute("SELECT id,settlement_for_check_id,reversal_for_entry_id FROM account_entries ORDER BY id").fetchall()
        columns = {row[1] for row in con.execute("PRAGMA table_info(account_entries)")}
        con.close()
        self.assertIn("settlement_for_check_id", columns)
        self.assertIn("reversal_for_entry_id", columns)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["settlement_for_check_id"], 77)
        self.assertEqual(rows[1]["reversal_for_entry_id"], rows[0]["id"])
        self.assertEqual(rows[2]["settlement_for_check_id"], check_id)

    def test_repeated_paid_return_cycles_keep_balance_correct(self):
        con = app.db()
        for cycle in range(2):
            payment = app.add_check_settlement(
                con, 9001, 1, 5000, f"receipt {cycle}", self.user, self.now
            )
            self.assertIsNotNone(payment)
            reversal = app.reverse_active_check_settlement(
                con, 9001, "1234567890123456", self.user, self.now, "test"
            )
            self.assertIsNotNone(reversal)
        totals = con.execute("""SELECT
            SUM(CASE WHEN entry_type='payment' THEN amount ELSE 0 END) AS payments,
            SUM(CASE WHEN entry_type='charge' THEN amount ELSE 0 END) AS reversals
            FROM account_entries WHERE settlement_for_check_id=9001
               OR reversal_for_entry_id IN
                  (SELECT id FROM account_entries WHERE settlement_for_check_id=9001)""").fetchone()
        self.assertEqual(totals["payments"], 10000)
        self.assertEqual(totals["reversals"], 10000)
        self.assertIsNone(app.active_check_settlement(con, 9001))
        con.close()

    def test_status_api_repeated_paid_return_cycles_balance_to_zero(self):
        con = app.db()
        cur = con.execute("""INSERT INTO customers(name,created_at,updated_at)
            VALUES('چرخه آزمون','2026-12-01','2026-12-01')""")
        con.commit()
        check = con.execute("""INSERT INTO checks
            (direction,sayad_id,amount,due_date,party_name,recipient_user,created_by,created_at,updated_at,check_type)
            VALUES('incoming','9876543210987654',6400,'2026-12-30','چرخه آزمون','accounting','manager','2026-12-01','2026-12-01','normal')""")
        check_id = check.lastrowid
        con.commit()
        con.close()

        app.update_status(check_id, app.StatusIn(status="paid"), self.user | {"role": "manager"})
        app.update_status(check_id, app.StatusIn(status="paid"), self.user | {"role": "manager"})
        app.correct_final_status(check_id, app.StatusCorrectionIn(status="returned", reason="آزمون برگشت اول"), self.user | {"role": "manager"})
        app.correct_final_status(check_id, app.StatusCorrectionIn(status="paid", reason="آزمون وصول دوم"), self.user | {"role": "manager"})
        app.correct_final_status(check_id, app.StatusCorrectionIn(status="returned", reason="آزمون برگشت دوم"), self.user | {"role": "manager"})

        con = app.db()
        totals = con.execute("""SELECT
            SUM(CASE WHEN entry_type='payment' THEN amount ELSE 0 END) AS payments,
            SUM(CASE WHEN entry_type='charge' THEN amount ELSE 0 END) AS charges,
            COUNT(*) AS entries
            FROM account_entries WHERE settlement_for_check_id=? OR reversal_for_entry_id IN
                (SELECT id FROM account_entries WHERE settlement_for_check_id=?)""",
            (check_id, check_id)).fetchone()
        self.assertEqual(totals["payments"], 12800)
        self.assertEqual(totals["charges"], 12800)
        self.assertEqual(totals["entries"], 4)
        self.assertIsNone(app.active_check_settlement(con, check_id))
        con.close()

    def test_permissions_are_grouped_and_user_management_is_manager_only(self):
        manager = {"username": "manager", "display_name": "مدیر معدن", "role": "manager"}
        catalog = app.permission_catalog(manager)
        groups = {item["group"] for item in catalog}
        self.assertIn("عملیات چک‌ها", groups)
        self.assertIn("حساب و گردش مالی", groups)
        self.assertIn("accounts.view", app.user_permissions(manager))
        accounting = {"username": "accounting", "display_name": "حسابداری", "role": "accounting"}
        self.assertIn("accounts.view", app.user_permissions(accounting))
        with self.assertRaises(app.HTTPException) as raised:
            app.set_user_permissions(
                "accounting",
                app.PermissionUpdate(permissions=["checks.view", "users.manage"]),
                manager
            )
        self.assertEqual(raised.exception.status_code, 400)

    def test_duplicate_settlement_and_reversal_are_idempotent(self):
        con = app.db()
        first = app.add_check_settlement(con, 9002, 1, 700, "receipt", self.user, self.now)
        second = app.add_check_settlement(con, 9002, 1, 700, "duplicate", self.user, self.now)
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        reversal = app.reverse_active_check_settlement(con, 9002, "1234567890123456", self.user, self.now)
        duplicate_reversal = app.reverse_active_check_settlement(con, 9002, "1234567890123456", self.user, self.now)
        self.assertIsNotNone(reversal)
        self.assertIsNone(duplicate_reversal)
        con.close()


if __name__ == "__main__":
    unittest.main()
