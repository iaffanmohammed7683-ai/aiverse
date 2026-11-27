import os
import re
import time
import hmac
import secrets
import hashlib
import threading
from io import BytesIO
from datetime import date, datetime, timezone
from functools import wraps
from zoneinfo import ZoneInfo

import pytesseract
import requests
from PIL import Image, ImageOps
from dotenv import load_dotenv
from flask import (
    Flask, request, jsonify, session, redirect, send_from_directory,
    abort, render_template
)
from postgrest.exceptions import APIError
from supabase import create_client


# ---------- paths and configuration ----------

BASE = os.path.dirname(os.path.abspath(__file__))

# Your .env file is in the parent "eventer2" folder, one level above api/app.py.
load_dotenv(os.path.join(BASE, "..", ".env"))

FEE = int(os.getenv("FEE", "0"))
REG_START = date.fromisoformat(os.getenv("REG_START", "2026-11-01"))
BUCKET = "payment-proofs"
IST = ZoneInfo("Asia/Kolkata")

# These templates exist in api/templates/.
PAGES = {"index.html", "register.html", "login.html"}

Image.MAX_IMAGE_PIXELS = 40_000_000
tries = {}

PARTS = {
    "AR/VR workshop",
    "Hands-on project building",
    "Cultural",
}


# ---------- Flask and Supabase ----------

app = Flask(
    __name__,
    template_folder=os.path.join(BASE, "templates"),
    static_folder=os.path.join(BASE, "static"),
)

app.secret_key = os.environ["SECRET_KEY"]
app.config.update(
    MAX_CONTENT_LENGTH=6 * 1024 * 1024,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("APP_ENV") != "dev",
)

sb = create_client(
    os.environ["SUPABASE_URL"],
    os.environ["SUPABASE_SERVICE_KEY"],
)


# ---------- health check & Render keep-alive ----------

@app.get("/health")
@app.get("/ping")
def health():
    """Lightweight endpoint for Render and external uptime monitoring."""
    return jsonify(status="ok"), 200


def _keep_alive():
    ping_url = (
        os.getenv("RENDER_EXTERNAL_URL") or os.getenv("SITE_URL") or ""
    ).rstrip("/")
    if not ping_url.startswith("http"):
        return
    while True:
        time.sleep(600)
        try:
            requests.get(f"{ping_url}/health", timeout=10)
        except Exception:
            pass


if os.getenv("APP_ENV") != "dev":
    threading.Thread(target=_keep_alive, daemon=True).start()


# ---------- pages ----------

@app.get("/")
def home():
    return render_template("index.html")


@app.get("/<name>.html")
def page(name):
    filename = f"{name}.html"
    if filename not in PAGES:
        abort(404)
    return render_template(filename)


@app.get("/qr.png")
def qr():
    # The supplied QR image is api/static/bank_qr.png.
    return send_from_directory(app.static_folder, "bank_qr.png")


@app.get("/pass/<code>")
def pass_page(code):
    return render_template("verify_ticket.html", code=code)


@app.get("/api/pass/<code>")
def pass_data(code):
    rows = (
        sb.table("registrations")
        .select("name,roll,college,branch,year,parts,pass_code")
        .eq("pass_code", code)
        .eq("status", "approved")
        .limit(1)
        .execute()
        .data
    )
    if not rows:
        return jsonify(error="Pass not found."), 404
    return jsonify(rows[0])


# ---------- admin authentication ----------

def admin_only(fn):
    @wraps(fn)
    def wrap(*args, **kwargs):
        if not session.get("admin"):
            if request.path.startswith("/api/"):
                return jsonify(error="Not signed in"), 401
            return redirect("/login.html")
        return fn(*args, **kwargs)
    return wrap


@app.get("/admin")
@admin_only
def admin():
    return render_template("admin.html")


@app.get("/admin/logout")
def logout():
    session.clear()
    return redirect("/login.html")


@app.post("/api/admin/login")
def login():
    body = request.get_json(silent=True) or {}

    user_ok = hmac.compare_digest(
        str(body.get("username", "")).encode(),
        os.environ["ADMIN_USERNAME"].encode(),
    )
    pass_ok = hmac.compare_digest(
        str(body.get("password", "")).encode(),
        os.environ["ADMIN_PASSWORD"].encode(),
    )

    if user_ok and pass_ok:
        session["admin"] = True
        return jsonify(ok=True)

    time.sleep(1)
    return jsonify(error="Wrong username or password."), 401


@app.get("/api/config")
def config():
    return jsonify(fee=FEE)


# ---------- student registration ----------

def sniff(data):
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "png"
    if data[:3] == b"\xff\xd8\xff":
        return "jpg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "webp"
    return None


def too_many(ip, limit=8, window=3600):
    now = time.time()
    hits = [t for t in tries.get(ip, []) if now - t < window] + [now]
    tries[ip] = hits
    return len(hits) > limit


def digit_runs(text):
    matches = re.findall(r"(?:\d[\s-]?){10,14}", text)
    return {re.sub(r"\D", "", match) for match in matches}


def ocr_text(data, utr):
    """Fast OCR optimised for Render free tier. Returns (text, ocr_error)."""
    try:
        img = Image.open(BytesIO(data))
        img.load()
        img = ImageOps.exif_transpose(img).convert("L")

        # Keep image sized reasonably so Tesseract finishes in 1-4 seconds
        if img.width < 700:
            img = img.resize((img.width * 2, img.height * 2))
        img.thumbnail((1500, 2200))

        # Invert dark-mode payment screenshots (like PhonePe dark theme)
        if sum(img.resize((32, 32)).getdata()) / 1024 < 110:
            img = ImageOps.invert(img)

        img = ImageOps.autocontrast(img)

        text = pytesseract.image_to_string(img, config="--psm 6", timeout=10)
        if utr not in digit_runs(text):
            text += "\n" + pytesseract.image_to_string(
                img, config="--psm 11", timeout=8
            )
        return text, None
    except pytesseract.TesseractNotFoundError:
        app.logger.error("Tesseract binary is not installed on the server.")
        return "", "OCR engine is not installed on the server. Deploy using Docker."
    except Exception as e:
        app.logger.exception("OCR failed: %s", e)
        return "", "Could not read your screenshot. Please upload a clear payment screenshot."


def verify_amount_and_utr(text, utr):
    """Verify ONLY that both the exact FEE amount and exact UTR appear in the screenshot."""
    if not text or len(text.strip()) < 10:
        return "Could not read text from the screenshot. Upload a clearer full-screen screenshot."

    # 1. Verify exact UTR
    if utr not in digit_runs(text):
        return "UTR ID in the screenshot does not match the UTR ID you entered."

    # 2. Verify exact FEE amount (e.g. 500 or 500.00)
    if FEE > 0:
        amount_pattern = rf"(?<![\d,.])(?:{FEE}|{FEE:,})(?:\.00?)?(?!\d)"
        if not re.search(amount_pattern, text.lower()):
            return f"Payment amount ₹{FEE} was not found in the screenshot."

    return None


@app.post("/api/register")
def register():
    try:
        form = request.form
        data_fields = {
            key: (form.get(key) or "").strip()
            for key in (
                "name", "roll", "phone", "email",
                "college", "branch", "year", "utr",
            )
        }
        parts = [
            part.strip()
            for part in (form.get("parts") or "").split(",")
            if part.strip()
        ]

        def bad(message):
            return jsonify(error=message), 400

        if not 3 <= len(data_fields["name"]) <= 80:
            return bad("Enter your full name.")

        if not 4 <= len(data_fields["roll"]) <= 20:
            return bad("Enter a valid roll number.")

        if not re.fullmatch(r"[6-9]\d{9}", data_fields["phone"]):
            return bad("Enter a 10-digit mobile number.")

        if (
            len(data_fields["email"]) > 120
            or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", data_fields["email"])
        ):
            return bad("Enter a valid email address.")

        if (
            not 3 <= len(data_fields["college"]) <= 120
            or not data_fields["branch"]
            or not data_fields["year"]
        ):
            return bad("Fill in all the details.")

        if not parts or not set(parts) <= PARTS:
            return bad("Pick at least one part to attend.")

        if not re.fullmatch(r"\d{12}", data_fields["utr"]):
            return bad("UTR must be 12 digits.")

        screenshot = request.files.get("screenshot")
        image_data = screenshot.read() if screenshot else b""
        extension = sniff(image_data)

        if (
            not image_data
            or not extension
            or len(image_data) > 5 * 1024 * 1024
        ):
            return bad("Upload a PNG, JPG or WebP screenshot under 5 MB.")

        ip = (
            request.headers.get("X-Forwarded-For", request.remote_addr or "")
            .split(",")[0]
            .strip()
        )
        if too_many(ip):
            return jsonify(
                error="Too many attempts. Please wait a while and try again."
            ), 429

        digest = hashlib.sha256(image_data).hexdigest()

        existing_utr = (
            sb.table("registrations")
            .select("id")
            .eq("utr", data_fields["utr"])
            .limit(1)
            .execute()
            .data
        )
        if existing_utr:
            return jsonify(
                error="This UTR ID has already been used. Check it and try again."
            ), 409

        existing_proof = (
            sb.table("registrations")
            .select("id")
            .eq("proof_hash", digest)
            .limit(1)
            .execute()
            .data
        )
        if existing_proof:
            return jsonify(error="This screenshot has already been used."), 409

        # OCR + verify ONLY Amount and UTR
        text, ocr_err = ocr_text(image_data, data_fields["utr"])
        if ocr_err:
            return jsonify(error=ocr_err), 422

        problem = verify_amount_and_utr(text, data_fields["utr"])
        if problem:
            return jsonify(error=problem), 422

        reference = "AV5-" + "".join(
            secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
            for _ in range(6)
        )
        storage_path = f"{reference}.{extension}"
        content_type = "image/jpeg" if extension == "jpg" else f"image/{extension}"

        try:
            sb.storage.from_(BUCKET).upload(
                storage_path,
                image_data,
                {"content-type": content_type},
            )
        except Exception as err:
            app.logger.exception("Supabase storage upload failed: %s", err)
            return jsonify(
                error="Could not save your screenshot. Please try again."
            ), 502

        try:
            registration = {
                **data_fields,
                "ref": reference,
                "parts": ", ".join(parts),
                "proof_path": storage_path,
                "proof_hash": digest,
                "verified": True,
                "verify_note": f"Verified: UTR {data_fields['utr']} and Rs {FEE} matched",
            }
            sb.table("registrations").insert(registration).execute()

        except APIError as error:
            sb.storage.from_(BUCKET).remove([storage_path])
            message = str(error).lower()

            if "proof_hash" in message:
                return jsonify(error="This screenshot has already been used."), 409

            if "utr" in message:
                return jsonify(
                    error="This UTR ID has already been used. Check it and try again."
                ), 409

            app.logger.exception("Supabase insert APIError: %s", error)
            return jsonify(
                error="Could not save your registration. Please try again."
            ), 500

        return jsonify(ref=reference)

    except Exception as exc:
        app.logger.exception("Unhandled error in /api/register: %s", exc)
        return jsonify(error=f"Server error: {str(exc)}"), 500


# ---------- admin ----------

def row_out(row):
    return {
        "id": row["id"],
        "name": row["name"],
        "college": row["college"],
        "phone": row["phone"],
        "dept": row["branch"],
        "email": row["email"],
        "roll": row["roll"],
        "status": row["status"],
        "utr": row["utr"],
        "parts": row["parts"],
        "passed": row["pass_sent"],
        "verify": row.get("verify_note"),
        "verified": row.get("verified"),
    }


@app.get("/api/admin/registrations")
@admin_only
def list_rows():
    rows = (
        sb.table("registrations")
        .select("*")
        .order("created_at", desc=True)
        .limit(200)
        .execute()
        .data
    )
    return jsonify(rows=[row_out(row) for row in rows])


def top(counter, count):
    items = sorted(counter.items(), key=lambda item: -item[1])
    output = items[:count]
    rest = sum(value for _, value in items[count:])
    return [list(item) for item in output] + ([["Others", rest]] if rest else [])


@app.get("/api/admin/summary")
@admin_only
def summary():
    rows = (
        sb.table("registrations")
        .select("status,branch,college,created_at")
        .range(0, 4999)
        .execute()
        .data
    )

    today = datetime.now(IST).date()
    per_day = [0] * max(0, (today - REG_START).days + 1)
    departments = {}
    colleges = {}
    today_count = 0

    for row in rows:
        branch = row["branch"]
        college = row["college"]
        departments[branch] = departments.get(branch, 0) + 1
        colleges[college] = colleges.get(college, 0) + 1

        created_day = (
            datetime.fromisoformat(
                row["created_at"].replace("Z", "+00:00")
            )
            .astimezone(IST)
            .date()
        )
        today_count += created_day == today

        day_index = (created_day - REG_START).days
        if 0 <= day_index < len(per_day):
            per_day[day_index] += 1

    approved = sum(row["status"] == "approved" for row in rows)

    return jsonify(
        total=len(rows),
        today=today_count,
        pending=len(rows) - approved,
        approved=approved,
        revenue=approved * FEE,
        fee=FEE,
        start=REG_START.isoformat(),
        perDay=per_day,
        groups={
            "dept": top(departments, 7),
            "college": top(colleges, 5),
        },
    )


@app.post("/api/admin/registrations/<int:rid>/approve")
@admin_only
def approve(rid):
    result = (
        sb.table("registrations")
        .update({
            "status": "approved",
            "approved_at": datetime.now(timezone.utc).isoformat(),
        })
        .eq("id", rid)
        .eq("status", "pending")
        .execute()
    )
    return jsonify(ok=True, changed=len(result.data))


@app.get("/api/admin/registrations/<int:rid>/proof")
@admin_only
def proof(rid):
    row = (
        sb.table("registrations")
        .select("proof_path")
        .eq("id", rid)
        .single()
        .execute()
        .data
    )
    signed = sb.storage.from_(BUCKET).create_signed_url(
        row["proof_path"], 60
    )
    return jsonify(url=signed.get("signedURL") or signed.get("signedUrl"))


@app.post("/api/admin/registrations/<int:rid>/epass")
@admin_only
def epass(rid):
    row = (
        sb.table("registrations")
        .select("*")
        .eq("id", rid)
        .single()
        .execute()
        .data
    )

    if row["status"] != "approved":
        return jsonify(error="Approve the payment first."), 409

    code = row["pass_code"] or "AVP-" + "".join(
        secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
        for _ in range(8)
    )

    sb.table("registrations").update(
        {"pass_code": code, "pass_sent": True}
    ).eq("id", rid).execute()

    return jsonify(
        ok=True,
        student={
            "id": row["id"],
            "name": row["name"],
            "roll": row["roll"],
            "dept": row["branch"],
            "college": row["college"],
            "parts": row.get("parts", ""),
            "pass_code": code,
        },
    )


@app.post("/api/admin/epasses/generate-all")
@admin_only
def generate_all_epasses():
    rows = (
        sb.table("registrations")
        .select("*")
        .eq("status", "approved")
        .order("id", desc=False)
        .range(0, 4999)
        .execute()
        .data
    )

    passes = []
    for row in rows:
        code = row["pass_code"] or "AVP-" + "".join(
            secrets.choice("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
            for _ in range(8)
        )
        if not row["pass_code"] or not row.get("pass_sent"):
            sb.table("registrations").update(
                {"pass_code": code, "pass_sent": True}
            ).eq("id", row["id"]).execute()

        passes.append({
            "id": row["id"],
            "name": row["name"],
            "roll": row["roll"],
            "dept": row["branch"],
            "college": row["college"],
            "parts": row.get("parts", ""),
            "pass_code": code,
        })

    return jsonify(ok=True, passes=passes)


if __name__ == "__main__":
    app.run(
        host="0.0.0.0",
        port=int(os.getenv("PORT", "5001")),
        debug=os.getenv("APP_ENV") == "dev",
    )
