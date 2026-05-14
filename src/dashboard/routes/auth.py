"""Auth blueprint — login / logout."""

from __future__ import annotations

import sqlite3

from flask import Blueprint, flash, g, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash

auth = Blueprint("auth", __name__)


def _get_db():
    from flask import current_app
    if "db" not in g:
        from src.dashboard.app import DB_PATH
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA journal_mode=WAL")
    return g.db


@auth.get("/login")
def login():
    if session.get("user_id"):
        return redirect(url_for("main.threats"))
    return render_template("login.html", next=request.args.get("next", "/"))


@auth.post("/login")
def login_post():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    next_url = request.form.get("next", "/")

    user = _get_db().execute(
        "SELECT * FROM users WHERE username=?", (username,)
    ).fetchone()

    if user is None or not check_password_hash(user["password_hash"], password):
        flash("Invalid username or password.", "danger")
        return render_template("login.html", next=next_url), 401

    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]
    session["role"] = user["role"]
    return redirect(next_url if next_url.startswith("/") else "/")


@auth.get("/logout")
def logout():
    session.clear()
    return redirect(url_for("auth.login"))
