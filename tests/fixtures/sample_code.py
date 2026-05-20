import os
import subprocess
from flask import Flask, request

app = Flask(__name__)

# SQL Injection - dangerous
@app.route("/user")
def get_user():
    user_id = request.args.get("id")
    query = f"SELECT * FROM users WHERE id = {user_id}"
    return execute_query(query)

# SQL Injection - safe (parameterized)
@app.route("/user_safe")
def get_user_safe():
    user_id = request.args.get("id")
    return execute_query("SELECT * FROM users WHERE id = %s", (user_id,))

# Command Injection - dangerous
@app.route("/ping")
def ping():
    host = request.args.get("host")
    os.system(f"ping -c 1 {host}")
    return "done"

# XSS - dangerous
@app.route("/render")
def render():
    name = request.args.get("name")
    return f"<div innerHTML={name}></div>"

# Hardcoded credentials
ADMIN_PASSWORD = "super_secret_password_123"
DEBUG_ENDPOINT = "/debug/secret"
