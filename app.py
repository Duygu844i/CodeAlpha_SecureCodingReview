"""INTENTIONALLY VULNERABLE demo app used as the audit target. Never deploy it."""
import hashlib
import os
import sqlite3
import subprocess

from flask import Flask, request, session

app = Flask(__name__)
app.secret_key = "secret123"
DB = os.environ.get("APP_DB", "users.db")


def db():
    return sqlite3.connect(DB)


def init_db():
    with db() as con:
        con.execute("CREATE TABLE IF NOT EXISTS users (name TEXT UNIQUE, pw TEXT)")


@app.post("/register")
def register():
    name = request.form["name"]
    pw = hashlib.md5(request.form["password"].encode()).hexdigest()
    with db() as con:
        con.execute("INSERT INTO users VALUES (?, ?)", (name, pw))
    return "registered"


@app.post("/login")
def login():
    name = request.form["name"]
    pw = hashlib.md5(request.form["password"].encode()).hexdigest()
    query = f"SELECT name FROM users WHERE name = '{name}' AND pw = '{pw}'"
    row = db().execute(query).fetchone()
    if row:
        session["user"] = row[0]
        return "welcome"
    return "bad credentials", 401


@app.get("/hello")
def hello():
    return "<h1>Hello " + request.args.get("name", "") + "</h1>"


@app.get("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    return subprocess.check_output("ping -c 1 " + host, shell=True)


@app.get("/file")
def read_file():
    with open(os.path.join("public", request.args["name"])) as f:
        return f.read()


if __name__ == "__main__":
    init_db()
    app.run(host="0.0.0.0", debug=True)
