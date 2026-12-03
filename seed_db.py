"""
Seed script for the Meridian Freight Logistics (MeridianTMS) practice target.

Generates a realistic-looking but entirely synthetic dataset: customers,
users, warehouses, vehicles, shipments, tracking events, invoices and
loyalty point balances. Run this once before starting the app:

    python seed_db.py
"""
import sqlite3
import random
import datetime
import os
from faker import Faker
from werkzeug.security import generate_password_hash

fake = Faker()
Faker.seed(1337)
random.seed(1337)

DB_PATH = os.path.join(os.path.dirname(__file__), "instance", "meridian.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS customers (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    company_name TEXT NOT NULL,
    contact_name TEXT,
    email TEXT,
    phone TEXT,
    billing_address TEXT,
    account_tier TEXT DEFAULT 'Standard',
    loyalty_points INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    email TEXT,
    role TEXT NOT NULL DEFAULT 'customer',   -- customer | dispatcher | admin
    customer_id INTEGER,
    created_at TEXT,
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);

CREATE TABLE IF NOT EXISTS warehouses (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT,
    city TEXT,
    state TEXT,
    address TEXT
);

CREATE TABLE IF NOT EXISTS vehicles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    plate TEXT,
    vehicle_type TEXT,
    driver_name TEXT,
    driver_phone TEXT
);

CREATE TABLE IF NOT EXISTS shipments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tracking_number TEXT UNIQUE,
    customer_id INTEGER,
    origin_warehouse_id INTEGER,
    destination_city TEXT,
    destination_state TEXT,
    destination_address TEXT,
    status TEXT,
    weight_kg REAL,
    service_level TEXT,
    vehicle_id INTEGER,
    created_at TEXT,
    eta TEXT,
    FOREIGN KEY (customer_id) REFERENCES customers(id),
    FOREIGN KEY (origin_warehouse_id) REFERENCES warehouses(id),
    FOREIGN KEY (vehicle_id) REFERENCES vehicles(id)
);

CREATE TABLE IF NOT EXISTS shipment_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shipment_id INTEGER,
    event_time TEXT,
    location TEXT,
    status TEXT,
    note TEXT,
    author TEXT,
    FOREIGN KEY (shipment_id) REFERENCES shipments(id)
);

CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shipment_id INTEGER,
    customer_id INTEGER,
    invoice_number TEXT,
    amount REAL,
    issued_date TEXT,
    due_date TEXT,
    status TEXT,
    FOREIGN KEY (shipment_id) REFERENCES shipments(id),
    FOREIGN KEY (customer_id) REFERENCES customers(id)
);

CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    shipment_id INTEGER,
    original_filename TEXT,
    stored_path TEXT,
    uploaded_by TEXT,
    uploaded_at TEXT,
    FOREIGN KEY (shipment_id) REFERENCES shipments(id)
);
"""

CITIES = [
    ("Columbus", "OH"), ("Memphis", "TN"), ("Dallas", "TX"), ("Reno", "NV"),
    ("Atlanta", "GA"), ("Kansas City", "MO"), ("Portland", "OR"),
    ("Charlotte", "NC"), ("Indianapolis", "IN"), ("Phoenix", "AZ"),
]

STATUSES = ["Picked Up", "In Transit", "At Hub", "Out for Delivery", "Delivered", "Delayed", "Exception"]
SERVICE_LEVELS = ["Standard Freight", "Expedited", "LTL", "Full Truckload", "White Glove"]
VEHICLE_TYPES = ["53ft Dry Van", "Reefer Trailer", "Flatbed", "Box Truck", "Sprinter Van"]


def run():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    if os.path.exists(DB_PATH):
        os.remove(DB_PATH)

    conn = sqlite3.connect(DB_PATH)
    conn.executescript(SCHEMA)

    # --- Warehouses ---
    warehouse_ids = []
    for city, state in CITIES:
        cur = conn.execute(
            "INSERT INTO warehouses (name, city, state, address) VALUES (?,?,?,?)",
            (f"Meridian DC - {city}", city, state, fake.street_address()),
        )
        warehouse_ids.append(cur.lastrowid)

    # --- Vehicles ---
    vehicle_ids = []
    for _ in range(25):
        cur = conn.execute(
            "INSERT INTO vehicles (plate, vehicle_type, driver_name, driver_phone) VALUES (?,?,?,?)",
            (fake.license_plate(), random.choice(VEHICLE_TYPES), fake.name(), fake.phone_number()),
        )
        vehicle_ids.append(cur.lastrowid)

    # --- Customers (companies) ---
    customer_ids = []
    company_suffixes = ["Manufacturing", "Distribution", "Foods", "Retail Group", "Industries",
                         "Supply Co.", "Wholesale", "Logistics Partners", "Building Materials", "Electronics"]
    for _ in range(18):
        company = f"{fake.last_name()} {random.choice(company_suffixes)}"
        cur = conn.execute(
            """INSERT INTO customers (company_name, contact_name, email, phone, billing_address, account_tier, loyalty_points)
               VALUES (?,?,?,?,?,?,?)""",
            (
                company,
                fake.name(),
                fake.company_email(),
                fake.phone_number(),
                fake.address().replace("\n", ", "),
                random.choice(["Standard", "Standard", "Preferred", "Enterprise"]),
                random.randint(50, 4000),
            ),
        )
        customer_ids.append(cur.lastrowid)

    # --- Users ---
    now = datetime.datetime.utcnow().isoformat()

    def add_user(username, password, role, customer_id=None, email=None):
        conn.execute(
            "INSERT INTO users (username, password_hash, email, role, customer_id, created_at) VALUES (?,?,?,?,?,?)",
            (username, generate_password_hash(password), email or f"{username}@example.com", role, customer_id, now),
        )

    # Staff accounts
    add_user("admin", "M3ridianAdmin!2024", "admin", email="it-admin@meridianfreight.com")
    add_user("dispatch.jramirez", "Dispatch2024!", "dispatcher", email="j.ramirez@meridianfreight.com")
    add_user("dispatch.ktanaka", "FleetOps#88", "dispatcher", email="k.tanaka@meridianfreight.com")

    # One customer-portal login per customer company, password = pattern a real org might reuse
    customer_usernames = []
    for cid in customer_ids:
        row = conn.execute("SELECT company_name, contact_name, email FROM customers WHERE id=?", (cid,)).fetchone()
        company_name, contact_name, email = row
        uname = (contact_name.split()[0][0] + contact_name.split()[-1]).lower()
        uname = "".join(c for c in uname if c.isalnum())
        pw = f"{contact_name.split()[-1]}{random.randint(100,999)}!"
        add_user(uname, pw, "customer", customer_id=cid, email=email)
        customer_usernames.append((uname, pw, company_name))

    # --- Shipments + events + invoices + documents ---
    tracking_seq = 48000
    for i in range(140):
        cid = random.choice(customer_ids)
        origin_wh = random.choice(warehouse_ids)
        dest_city, dest_state = random.choice(CITIES)
        status = random.choices(STATUSES, weights=[10, 25, 15, 10, 30, 7, 3])[0]
        created = fake.date_time_between(start_date="-75d", end_date="-1d")
        eta = created + datetime.timedelta(days=random.randint(1, 9))
        tracking_seq += random.randint(3, 11)
        tracking_number = f"MFL{tracking_seq}US"

        cur = conn.execute(
            """INSERT INTO shipments
               (tracking_number, customer_id, origin_warehouse_id, destination_city, destination_state,
                destination_address, status, weight_kg, service_level, vehicle_id, created_at, eta)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                tracking_number, cid, origin_wh, dest_city, dest_state,
                fake.street_address(), status, round(random.uniform(40, 18000), 1),
                random.choice(SERVICE_LEVELS), random.choice(vehicle_ids),
                created.isoformat(), eta.isoformat(),
            ),
        )
        shipment_id = cur.lastrowid

        # A handful of tracking events per shipment
        n_events = random.randint(2, 5)
        event_time = created
        dispatchers = ["J. Ramirez", "K. Tanaka", "Dispatch System"]
        sample_notes = [
            "Picked up from dock 4, seal verified.",
            "Delayed at weigh station, driver resting per HOS.",
            "Customer requested delivery window change, left voicemail.",
            "Pallet shift noted during transfer at hub, repacked and secured.",
            "Awaiting customs paperwork before cross-dock.",
            "Driver reports minor delay due to weather on I-40.",
            "Confirmed signature on file at destination dock.",
        ]
        for e in range(n_events):
            event_time = event_time + datetime.timedelta(hours=random.randint(4, 30))
            conn.execute(
                "INSERT INTO shipment_events (shipment_id, event_time, location, status, note, author) VALUES (?,?,?,?,?,?)",
                (
                    shipment_id, event_time.isoformat(),
                    f"{dest_city}, {dest_state}" if e == n_events - 1 else f"{random.choice(CITIES)[0]} Hub",
                    status if e == n_events - 1 else random.choice(STATUSES[:4]),
                    random.choice(sample_notes),
                    random.choice(dispatchers),
                ),
            )

        # Invoice
        amount = round(random.uniform(180, 12500), 2)
        issued = created + datetime.timedelta(days=1)
        due = issued + datetime.timedelta(days=30)
        inv_status = random.choices(["Paid", "Open", "Overdue"], weights=[55, 30, 15])[0]
        conn.execute(
            """INSERT INTO invoices (shipment_id, customer_id, invoice_number, amount, issued_date, due_date, status)
               VALUES (?,?,?,?,?,?,?)""",
            (shipment_id, cid, f"INV-{10000+shipment_id}", amount, issued.date().isoformat(),
             due.date().isoformat(), inv_status),
        )

    conn.commit()
    conn.close()

    print(f"Seeded database at {DB_PATH}")
    print("\n--- Staff logins ---")
    print("  admin            / M3ridianAdmin!2024   (role: admin)")
    print("  dispatch.jramirez/ Dispatch2024!         (role: dispatcher)")
    print("  dispatch.ktanaka / FleetOps#88           (role: dispatcher)")
    print("\n--- Sample customer-portal logins (full list also in instance/seeded_credentials.txt) ---")
    for uname, pw, company in customer_usernames[:5]:
        print(f"  {uname:12s} / {pw:16s} ({company})")

    with open(os.path.join(os.path.dirname(__file__), "instance", "seeded_credentials.txt"), "w") as f:
        f.write("Staff:\n")
        f.write("  admin / M3ridianAdmin!2024 (admin)\n")
        f.write("  dispatch.jramirez / Dispatch2024! (dispatcher)\n")
        f.write("  dispatch.ktanaka / FleetOps#88 (dispatcher)\n\n")
        f.write("Customers:\n")
        for uname, pw, company in customer_usernames:
            f.write(f"  {uname} / {pw}  ({company})\n")


if __name__ == "__main__":
    run()
