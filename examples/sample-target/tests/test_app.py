import sqlite3
from app.db import get_user_by_username
from app.auth import get_invoice


def test_get_user_by_username():
    conn = sqlite3.connect(":memory:")
    conn.execute("CREATE TABLE users (id INTEGER, username TEXT, role TEXT)")
    conn.execute("INSERT INTO users VALUES (1, 'alice', 'user')")
    row = get_user_by_username(conn, "alice")
    assert row == (1, "alice", "user")


def test_get_invoice_owner():
    invoices = {"inv-1": {"id": "inv-1", "owner_id": "user-1", "amount": 100}}
    inv = get_invoice(invoices, "inv-1", "user-1")
    assert inv["amount"] == 100
