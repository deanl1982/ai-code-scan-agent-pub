# Vulnerable Python file: SQL Injection
# CWE-89 | OWASP A03:2021 Injection

import sqlite3


def get_user(username: str):
    """Fetch a user by username — vulnerable to SQL injection."""
    conn = sqlite3.connect("users.db")
    cursor = conn.cursor()
    # VULNERABILITY: String formatting in SQL query
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()


def search_products(search_term: str, category: str):
    """Search products — vulnerable to SQL injection via concatenation."""
    conn = sqlite3.connect("shop.db")
    cursor = conn.cursor()
    # VULNERABILITY: String concatenation in SQL query
    query = "SELECT * FROM products WHERE name LIKE '%" + search_term + "%' AND category = '" + category + "'"
    cursor.execute(query)
    return cursor.fetchall()


def delete_order(order_id):
    """Delete an order — vulnerable to SQL injection."""
    conn = sqlite3.connect("orders.db")
    cursor = conn.cursor()
    # VULNERABILITY: f-string interpolation in SQL
    cursor.execute(f"DELETE FROM orders WHERE id = {order_id}")
    conn.commit()
