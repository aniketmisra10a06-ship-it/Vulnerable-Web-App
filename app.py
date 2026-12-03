import os
import sqlite3
import time
import datetime
from functools import wraps

from flask import (
    Flask, request, redirect, url_for, render_template, session,
    jsonify, g, send_file, abort, make_response
)
from werkzeug.security import check_password_hash

import auth

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "instance", "meridian.db")
UPLOAD_DIR = os.path.join(BASE_DIR, "uploads")

app = Flask(__name__)
app.secret_key = "flask-ui-session-not-the-vulnerable-one"  # only used for flash messages


# ---------------------------------------------------------------- database --
def get_db():
    if "db" not in g:
        g.db = sqlite3.connect(DB_PATH)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


# -------------------------------------------------------------- auth utils --
def current_user():
    token = request.cookies.get("mtms_session")
    if not token:
        return None
    payload = auth.verify_token(token)
    return payload


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        user = current_user()
        if not user:
            return redirect(url_for("login", next=request.path))
        g.current_user = user
        return f(*args, **kwargs)
    return wrapper


def roles_required(*roles):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            user = current_user()
            if not user:
                return redirect(url_for("login", next=request.path))
            if user.get("role") not in roles:
                abort(403)
            g.current_user = user
            return f(*args, **kwargs)
        return wrapper
    return decorator


# ------------------------------------------------------------- misc / meta --
@app.after_request
def add_headers(resp):
    resp.headers["X-Powered-By"] = "MeridianTMS 2.3.1"
    return resp


@app.route("/robots.txt")
def robots():
    body = (
        "User-agent: *\n"
        "Disallow: /admin-portal-7741/\n"
        "Disallow: /api/internal/\n"
        "Disallow: /uploads/\n"
        "Disallow: /_old-portal/\n"
    )
    return app.response_class(body, mimetype="text/plain")


@app.route("/openapi.json")
def openapi_spec():
    return send_file(os.path.join(BASE_DIR, "openapi.json"), mimetype="application/json")


@app.route("/meridian-api.postman_collection.json")
def postman_collection():
    return send_file(os.path.join(BASE_DIR, "meridian-api.postman_collection.json"),
                      mimetype="application/json")


@app.route("/developers")
def developers():
    return render_template("developers.html")


# ----------------------------------------------------------------- 403/404 --
@app.errorhandler(403)
def forbidden(e):
    return render_template("error.html", code=403, message="Forbidden"), 403


@app.errorhandler(404)
def not_found(e):
    return render_template("error.html", code=404, message="Not Found"), 404


# ------------------------------------------------------------------- login --
@app.route("/", methods=["GET"])
def index():
    if current_user():
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        return render_template("login.html", next=request.args.get("next", ""))

    db = get_db()
    username = request.form.get("username", "")
    password = request.form.get("password", "")

    user = db.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    if not user or not check_password_hash(user["password_hash"], password):
        return render_template("login.html", error="Invalid username or password.", next=request.form.get("next", ""))

    token = auth.create_token({
        "sub": user["id"],
        "username": user["username"],
        "role": user["role"],
        "customer_id": user["customer_id"],
    })

    resp = make_response(redirect(request.form.get("next") or url_for("dashboard")))
    resp.set_cookie("mtms_session", token, httponly=False)  # httponly off: XSS PoC can read it, like plenty of real apps
    return resp


@app.route("/logout")
def logout():
    resp = make_response(redirect(url_for("login")))
    resp.delete_cookie("mtms_session")
    return resp


# --------------------------------------------------------------- dashboard --
@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    user = g.current_user

    if user["role"] == "customer":
        shipments = db.execute(
            "SELECT * FROM shipments WHERE customer_id = ? ORDER BY created_at DESC LIMIT 25",
            (user["customer_id"],),
        ).fetchall()
        customer = db.execute("SELECT * FROM customers WHERE id = ?", (user["customer_id"],)).fetchone()
        return render_template("dashboard_customer.html", shipments=shipments, customer=customer, user=user)

    # dispatcher / admin view
    shipments = db.execute(
        "SELECT s.*, c.company_name FROM shipments s JOIN customers c ON c.id = s.customer_id "
        "ORDER BY s.created_at DESC LIMIT 40"
    ).fetchall()
    return render_template("dashboard_staff.html", shipments=shipments, user=user)


# ---------------------------------------------------------------- shipments --
@app.route("/search")
@login_required
def search_page():
    return render_template("search.html", user=g.current_user)


@app.route("/api/shipments/search")
@login_required
def api_search_shipments():
    """Free-text shipment search.

    VULNERABLE: the query string is interpolated directly into the SQL
    statement rather than bound as a parameter.
    """
    q = request.args.get("q", "")
    db = get_db()
    sql = (
        "SELECT s.id, s.tracking_number, s.destination_city, s.destination_state, "
        "s.status, s.service_level, c.company_name "
        "FROM shipments s JOIN customers c ON c.id = s.customer_id "
        "WHERE s.tracking_number LIKE '%" + q + "%' "
        "OR s.destination_city LIKE '%" + q + "%' "
        "OR s.destination_address LIKE '%" + q + "%'"
        " LIMIT 50"
    )
    try:
        rows = db.execute(sql).fetchall()
    except sqlite3.Error as e:
        return jsonify({"error": "query failed", "detail": str(e)}), 400

    return jsonify([dict(r) for r in rows])


@app.route("/shipments/<int:shipment_id>")
@login_required
def shipment_detail(shipment_id):
    """VULNERABLE: IDOR. Any authenticated user (any customer account) can
    view any shipment by id, regardless of ownership -- there is no check
    that shipment.customer_id matches the logged-in user's customer_id."""
    db = get_db()
    shipment = db.execute(
        "SELECT s.*, c.company_name, w.name as origin_name, w.city as origin_city, "
        "v.plate, v.driver_name "
        "FROM shipments s "
        "JOIN customers c ON c.id = s.customer_id "
        "LEFT JOIN warehouses w ON w.id = s.origin_warehouse_id "
        "LEFT JOIN vehicles v ON v.id = s.vehicle_id "
        "WHERE s.id = ?",
        (shipment_id,),
    ).fetchone()
    if not shipment:
        abort(404)

    events = db.execute(
        "SELECT * FROM shipment_events WHERE shipment_id = ? ORDER BY event_time ASC",
        (shipment_id,),
    ).fetchall()
    documents = db.execute(
        "SELECT * FROM documents WHERE shipment_id = ? ORDER BY uploaded_at DESC",
        (shipment_id,),
    ).fetchall()

    return render_template(
        "shipment_detail.html",
        shipment=shipment, events=events, documents=documents, user=g.current_user,
    )


@app.route("/shipments/<int:shipment_id>/customer-note", methods=["POST"])
@login_required
def add_customer_note(shipment_id):
    """Customer-supplied 'delivery instructions' note. Stored verbatim and
    rendered without escaping on the dispatcher queue/detail views --
    VULNERABLE to stored XSS against staff accounts."""
    db = get_db()
    note = request.form.get("note", "")
    db.execute(
        "INSERT INTO shipment_events (shipment_id, event_time, location, status, note, author) "
        "VALUES (?, ?, '', 'Customer Note', ?, ?)",
        (shipment_id, datetime.datetime.utcnow().isoformat(), note, g.current_user.get("username")),
    )
    db.commit()
    return redirect(url_for("shipment_detail", shipment_id=shipment_id))


# ------------------------------------------------------------------ invoices --
@app.route("/invoices/<int:invoice_id>")
@login_required
def invoice_detail(invoice_id):
    """VULNERABLE: IDOR, same pattern as shipments -- no ownership check."""
    db = get_db()
    invoice = db.execute(
        "SELECT i.*, c.company_name, c.billing_address, s.tracking_number "
        "FROM invoices i "
        "JOIN customers c ON c.id = i.customer_id "
        "JOIN shipments s ON s.id = i.shipment_id "
        "WHERE i.id = ?",
        (invoice_id,),
    ).fetchone()
    if not invoice:
        abort(404)
    return render_template("invoice_detail.html", invoice=invoice, user=g.current_user)


# ----------------------------------------------------------------- uploads --
@app.route("/shipments/<int:shipment_id>/documents/upload", methods=["POST"])
@login_required
def upload_document(shipment_id):
    """VULNERABLE: unrestricted file upload. No extension allow-list, and the
    original filename is trusted as-is, so a '..' sequence in the filename
    can write outside the intended per-shipment folder."""
    file = request.files.get("file")
    if not file or file.filename == "":
        return redirect(url_for("shipment_detail", shipment_id=shipment_id))

    shipment_dir = os.path.join(UPLOAD_DIR, str(shipment_id))
    os.makedirs(shipment_dir, exist_ok=True)

    # Intentionally not using werkzeug.utils.secure_filename here.
    dest_path = os.path.join(shipment_dir, file.filename)
    file.save(dest_path)

    db = get_db()
    db.execute(
        "INSERT INTO documents (shipment_id, original_filename, stored_path, uploaded_by, uploaded_at) "
        "VALUES (?,?,?,?,?)",
        (shipment_id, file.filename, dest_path, g.current_user.get("username"),
         datetime.datetime.utcnow().isoformat()),
    )
    db.commit()
    return redirect(url_for("shipment_detail", shipment_id=shipment_id))


@app.route("/uploads/<int:shipment_id>/")
@login_required
def browse_shipment_uploads(shipment_id):
    """VULNERABLE: directory listing with no ownership check."""
    shipment_dir = os.path.join(UPLOAD_DIR, str(shipment_id))
    if not os.path.isdir(shipment_dir):
        files = []
    else:
        files = sorted(os.listdir(shipment_dir))
    return render_template("uploads_browse.html", shipment_id=shipment_id, files=files)


@app.route("/uploads/<int:shipment_id>/<path:filename>")
@login_required
def get_shipment_upload(shipment_id, filename):
    """VULNERABLE: path built by naive concatenation rather than a
    traversal-safe join, and no ownership check against the shipment."""
    shipment_dir = os.path.join(UPLOAD_DIR, str(shipment_id))
    full_path = os.path.normpath(os.path.join(shipment_dir, filename))
    # NOTE: no check that full_path is actually inside shipment_dir --
    # a filename of '../../something' escapes it.
    if not os.path.isfile(full_path):
        abort(404)
    return send_file(full_path)


# ------------------------------------------------------------------ loyalty --
@app.route("/api/loyalty/balance")
@login_required
def loyalty_balance():
    user = g.current_user
    if user["role"] != "customer":
        abort(403)
    db = get_db()
    row = db.execute("SELECT loyalty_points FROM customers WHERE id = ?", (user["customer_id"],)).fetchone()
    return jsonify({"loyalty_points": row["loyalty_points"] if row else 0})


@app.route("/api/loyalty/redeem", methods=["POST"])
@login_required
def loyalty_redeem():
    """Redeem loyalty points for a shipping credit.

    VULNERABLE: classic check-then-act race condition. The balance is read,
    validated in application code, and only written back after a simulated
    processing delay -- with no row locking or atomic SQL update. Firing many
    concurrent requests (e.g. Burp/Caido Turbo-Intruder-style single-packet
    attack) can redeem far more points than the account actually has.
    """
    user = g.current_user
    if user["role"] != "customer":
        abort(403)

    cost = int(request.json.get("cost", 500)) if request.is_json else int(request.form.get("cost", 500))

    db = get_db()
    row = db.execute("SELECT loyalty_points FROM customers WHERE id = ?", (user["customer_id"],)).fetchone()
    balance = row["loyalty_points"] if row else 0

    if balance < cost:
        return jsonify({"error": "insufficient points", "balance": balance}), 400

    # Simulated fraud-check / processing latency -- this is the race window.
    time.sleep(0.2)

    new_balance = balance - cost
    db.execute("UPDATE customers SET loyalty_points = ? WHERE id = ?", (new_balance, user["customer_id"]))
    db.commit()

    return jsonify({"redeemed": cost, "new_balance": new_balance})


# -------------------------------------------------------------------- admin --
@app.route("/admin-portal-7741/")
def admin_portal():
    """Hidden (unlinked) admin dashboard. Not indexed in nav and disallowed
    in robots.txt, but reachable directly -- a good ffuf/Nuclei discovery
    target. Access control itself relies on the session token, which is
    forgeable (see auth.py: weak HS256 secret + accepted alg=none)."""
    user = current_user()
    if not user or user.get("role") != "admin":
        abort(403)

    db = get_db()
    customers = db.execute("SELECT * FROM customers ORDER BY company_name").fetchall()
    users = db.execute("SELECT id, username, email, role, customer_id FROM users ORDER BY role, username").fetchall()
    overdue_invoices = db.execute(
        "SELECT i.*, c.company_name FROM invoices i JOIN customers c ON c.id = i.customer_id "
        "WHERE i.status = 'Overdue' ORDER BY i.due_date ASC"
    ).fetchall()

    return render_template("admin.html", customers=customers, users=users,
                            overdue_invoices=overdue_invoices, user=user)


# ------------------------------------------------------------------ JSON API --
@app.route("/api/shipments/<int:shipment_id>")
@login_required
def api_shipment(shipment_id):
    """VULNERABLE: IDOR -- same missing ownership check, exposed over the
    JSON API (useful for Postman practice)."""
    db = get_db()
    shipment = db.execute("SELECT * FROM shipments WHERE id = ?", (shipment_id,)).fetchone()
    if not shipment:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(shipment))


@app.route("/api/customers/<int:customer_id>")
@login_required
def api_customer(customer_id):
    """VULNERABLE: IDOR -- discloses another company's contact/billing info
    and loyalty balance."""
    db = get_db()
    customer = db.execute("SELECT * FROM customers WHERE id = ?", (customer_id,)).fetchone()
    if not customer:
        return jsonify({"error": "not found"}), 404
    return jsonify(dict(customer))


@app.route("/api/internal/health")
def internal_health():
    """Unauthenticated internal diagnostics endpoint -- discoverable via
    ffuf/Nuclei, discloses stack/version details useful for recon."""
    return jsonify({
        "service": "meridian-tms-web",
        "version": "2.3.1",
        "build": "2026.11.02-rc3",
        "python": "3.11",
        "framework": "Flask 3.0 / Werkzeug 3.0",
        "db": "sqlite3",
        "env": "production",
    })


if __name__ == "__main__":
    if not os.path.exists(DB_PATH):
        print("No database found. Run `python seed_db.py` first.")
    os.makedirs(UPLOAD_DIR, exist_ok=True)
    app.run(host="0.0.0.0", port=5000, debug=True, threaded=True)
