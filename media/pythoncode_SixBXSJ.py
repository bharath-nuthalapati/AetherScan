from flask import Flask, request
import sqlite3
import pickle
import os

app = Flask(__name__)
app.secret_key = "secret123"  # Hardcoded key

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']

    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()

    # 🔴 SQL Injection
    query = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
    cursor.execute(query)

    if cursor.fetchone():
        return "Login successful"

@app.route('/load')
def load():
    data = request.args.get('data')

    # 🔴 Insecure Deserialization
    obj = pickle.loads(bytes.fromhex(data))
    return str(obj)

@app.route('/file')
def read_file():
    filename = request.args.get('name')

    # 🔴 Path Traversal
    return open("files/" + filename).read()

if __name__ == "__main__":
    app.run(debug=True)  # 🔴 Debug mode enabled
