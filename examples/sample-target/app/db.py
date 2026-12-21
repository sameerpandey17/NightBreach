import sqlite3


def get_user_by_username(conn: sqlite3.Connection, username: str):
    # Intentional demo vulnerability (CWE-89): raw f-string SQL interpolation
    query = f"SELECT id, username, role FROM users WHERE username = '{username}'"
    return conn.execute(query).fetchone()
