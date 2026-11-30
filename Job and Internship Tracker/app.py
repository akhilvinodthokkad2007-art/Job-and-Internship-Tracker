import csv
import io
import os
import re
import secrets
import sys

from datetime import date, datetime, timedelta
from functools import wraps
from getpass import getpass
from urllib.parse import urlsplit

import mysql.connector

from flask import (
    Flask,
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    session,
    url_for
)

from jinja2 import DictLoader

from werkzeug.security import (
    check_password_hash,
    generate_password_hash
)


# ==================================================
# APPLICATION SETTINGS
# ==================================================

app = Flask(__name__)

app.secret_key = (
    os.getenv("SECRET_KEY")
    or secrets.token_hex(32)
)

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=65536
)

STATES = [
    "Saved",
    "Applied",
    "Interview",
    "Selected",
    "Rejected",
    "Withdrawn"
]


# ==================================================
# DATABASE CONNECTION
# ==================================================

def db(sql, values=(), one=False):
    connection = mysql.connector.connect(
        host=os.getenv("DB_HOST", "localhost"),
        user=os.getenv("DB_USER", "root"),
        password=os.getenv("DB_PASSWORD", ""),
        database=os.getenv("DB_NAME", "job_tracker"),
        port=int(os.getenv("DB_PORT", "3306")),
        connection_timeout=10
    )

    try:
        cursor = connection.cursor(dictionary=True)

        try:
            cursor.execute(sql, values)

            if cursor.with_rows:
                rows = cursor.fetchall()

                if one:
                    return rows[0] if rows else None

                return rows

            connection.commit()
            return cursor.lastrowid

        finally:
            cursor.close()

    finally:
        connection.close()


# ==================================================
# CREATE THE REQUIRED TABLES
# ==================================================

def initialize():
    tables = [

        """
        CREATE TABLE IF NOT EXISTS cp_users (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(80) NOT NULL,
            email VARCHAR(180) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            skills TEXT,
            education VARCHAR(150) DEFAULT '',
            location VARCHAR(100) DEFAULT '',
            is_admin BOOLEAN NOT NULL DEFAULT FALSE
        )
        """,

        """
        CREATE TABLE IF NOT EXISTS cp_companies (
            id INT AUTO_INCREMENT PRIMARY KEY,
            name VARCHAR(100) NOT NULL UNIQUE,
            industry VARCHAR(100) NOT NULL,
            location VARCHAR(100) NOT NULL,
            website VARCHAR(500) NOT NULL,
            description TEXT NOT NULL
        )
        """,

        """
        CREATE TABLE IF NOT EXISTS cp_jobs (
            id INT AUTO_INCREMENT PRIMARY KEY,
            company_id INT NOT NULL,
            title VARCHAR(150) NOT NULL,
            kind VARCHAR(20) NOT NULL,
            location VARCHAR(100) NOT NULL,
            skills TEXT NOT NULL,
            description TEXT NOT NULL,
            deadline DATE NOT NULL,
            apply_url VARCHAR(500) NOT NULL,

            created_at TIMESTAMP
                DEFAULT CURRENT_TIMESTAMP,

            FOREIGN KEY (company_id)
                REFERENCES cp_companies(id)
        )
        """,

        """
        CREATE TABLE IF NOT EXISTS cp_applications (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            job_id INT NOT NULL,
            status VARCHAR(20) NOT NULL DEFAULT 'Saved',
            interview_at DATETIME NULL,
            notes TEXT,

            updated_at TIMESTAMP
                DEFAULT CURRENT_TIMESTAMP
                ON UPDATE CURRENT_TIMESTAMP,

            UNIQUE KEY one_application (
                user_id,
                job_id
            ),

            FOREIGN KEY (user_id)
                REFERENCES cp_users(id),

            FOREIGN KEY (job_id)
                REFERENCES cp_jobs(id)
        )
        """,

        """
        CREATE TABLE IF NOT EXISTS cp_reviews (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id INT NOT NULL,
            company_id INT NOT NULL,
            rating INT NOT NULL,
            comment TEXT NOT NULL,

            created_at TIMESTAMP
                DEFAULT CURRENT_TIMESTAMP,

            UNIQUE KEY one_review (
                user_id,
                company_id
            ),

            FOREIGN KEY (user_id)
                REFERENCES cp_users(id),

            FOREIGN KEY (company_id)
                REFERENCES cp_companies(id)
        )
        """
    ]

    for sql in tables:
        db(sql)


# ==================================================
# SECURITY HELPERS
# ==================================================

def csrf():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(32)

    return session["csrf"]


@app.before_request
def prepare_request():
    g.user = None

    if request.method == "POST":
        submitted = request.form.get("csrf", "")
        expected = session.get("csrf", "missing")

        if not secrets.compare_digest(
            submitted,
            expected
        ):
            abort(
                400,
                "Form expired. Refresh the page and try again."
            )

    if session.get("user_id"):
        g.user = db(
            "SELECT * FROM cp_users WHERE id=%s",
            (session["user_id"],),
            one=True
        )


def login_required(function):
    @wraps(function)
    def wrapped(*args, **kwargs):
        if not g.user:
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapped


# ==================================================
# SKILL MATCHING AND URL VALIDATION
# ==================================================

def skill_set(text):
    return {
        item.strip().lower()
        for item in (text or "").split(",")
        if item.strip()
    }


def match(job):
    required = skill_set(job["skills"])

    own = (
        skill_set(g.user["skills"])
        if g.user
        else set()
    )

    return {
        "matched": sorted(required & own),
        "missing": sorted(required - own),

        "percent": (
            round(
                100 * len(required & own)
                / len(required)
            )
            if required
            else None
        )
    }


def valid_url(value):
    try:
        parsed = urlsplit(value)

        return (
            len(value) <= 500
            and parsed.scheme in ("http", "https")
            and bool(parsed.hostname)
        )

    except ValueError:
        return False


@app.context_processor
def template_helpers():
    return {
        "csrf": csrf,
        "states": STATES,
        "match": match,
        "today": date.today()
    }


# ==================================================
# REGISTRATION PAGE
# ==================================================

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()

        email = request.form.get(
            "email", ""
        ).strip().lower()

        password = request.form.get("password", "")

        valid = (
            1 <= len(name) <= 80
            and len(email) <= 180
            and re.fullmatch(
                r"[^\s@]+@[^\s@]+\.[^\s@]+",
                email
            )
            and 8 <= len(password) <= 128
        )

        if not valid:
            flash(
                "Enter your name, a valid email, and "
                "a password of 8–128 characters."
            )

        else:
            try:
                db(
                    """
                    INSERT INTO cp_users
                    (name, email, password_hash)
                    VALUES (%s, %s, %s)
                    """,
                    (
                        name,
                        email,
                        generate_password_hash(password)
                    )
                )

                flash("Account created. Please sign in.")

                return redirect(url_for("login"))

            except mysql.connector.IntegrityError as error:
                if error.errno != 1062:
                    raise

                flash("An account already uses that email.")

    return render_template(
        "auth.html",
        registering=True
    )


# ==================================================
# LOGIN AND LOGOUT
# ==================================================

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get(
            "email", ""
        ).strip().lower()

        user = db(
            "SELECT * FROM cp_users WHERE email=%s",
            (email,),
            one=True
        )

        password = request.form.get("password", "")

        if user and check_password_hash(
            user["password_hash"],
            password
        ):
            session.clear()
            session["user_id"] = user["id"]

            return redirect(url_for("dashboard"))

        flash("Email or password is incorrect.")

    return render_template(
        "auth.html",
        registering=False
    )


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ==================================================
# DASHBOARD
# ==================================================

@app.route("/")
@login_required
def dashboard():
    rows = db(
        """
        SELECT status, COUNT(*) AS total
        FROM cp_applications
        WHERE user_id=%s
        GROUP BY status
        """,
        (g.user["id"],)
    )

    counts = {
        row["status"]: row["total"]
        for row in rows
    }

    interviews = db(
        """
        SELECT a.*, j.title, c.name

        FROM cp_applications a

        JOIN cp_jobs j
            ON j.id=a.job_id

        JOIN cp_companies c
            ON c.id=j.company_id

        WHERE a.user_id=%s
          AND a.status='Interview'
          AND a.interview_at >= NOW()

        ORDER BY a.interview_at
        LIMIT 5
        """,
        (g.user["id"],)
    )

    deadlines = db(
        """
        SELECT j.*, c.name

        FROM cp_applications a

        JOIN cp_jobs j
            ON j.id=a.job_id

        JOIN cp_companies c
            ON c.id=j.company_id

        WHERE a.user_id=%s
          AND a.status='Saved'
          AND j.deadline BETWEEN %s AND %s

        ORDER BY j.deadline
        """,
        (
            g.user["id"],
            date.today(),
            date.today() + timedelta(days=7)
        )
    )

    return render_template(
        "dashboard.html",
        counts=counts,
        interviews=interviews,
        deadlines=deadlines
    )


# ==================================================
# USER PROFILE
# ==================================================

@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    if request.method == "POST":
        education = request.form.get(
            "education", ""
        ).strip()

        location = request.form.get(
            "location", ""
        ).strip()

        skills = request.form.get(
            "skills", ""
        ).strip()

        if (
            len(education) > 150
            or len(location) > 100
            or len(skills) > 3000
        ):
            abort(400, "Profile fields are too long.")

        db(
            """
            UPDATE cp_users

            SET education=%s,
                location=%s,
                skills=%s

            WHERE id=%s
            """,
            (
                education,
                location,
                skills,
                g.user["id"]
            )
        )

        flash(
            "Profile updated. Explore jobs to see "
            "your skill matches."
        )

        return redirect(url_for("profile"))

    return render_template("profile.html")


# ==================================================
# JOB DISCOVERY
# ==================================================

@app.route("/jobs")
@login_required
def jobs():
    query = request.args.get("q", "").strip()

    location = request.args.get(
        "location", ""
    ).strip()

    kind = request.args.get("kind", "")

    sql = """
        SELECT j.*, c.name

        FROM cp_jobs j

        JOIN cp_companies c
            ON c.id=j.company_id

        WHERE j.deadline >= %s
    """

    values = [date.today()]

    if query:
        sql += """
            AND (
                j.title LIKE %s
                OR c.name LIKE %s
                OR j.skills LIKE %s
            )
        """

        values.extend([f"%{query}%"] * 3)

    if location:
        sql += " AND j.location LIKE %s"
        values.append(f"%{location}%")

    if kind in ("Job", "Internship"):
        sql += " AND j.kind=%s"
        values.append(kind)

    sql += " ORDER BY j.id DESC"

    rows = db(sql, tuple(values))

    return render_template(
        "jobs.html",
        jobs=rows,
        query=query,
        location=location,
        kind=kind
    )


# ==================================================
# JOB DETAILS
# ==================================================

@app.route("/jobs/<int:job_id>")
@login_required
def job_detail(job_id):
    job = db(
        """
        SELECT j.*, c.name

        FROM cp_jobs j

        JOIN cp_companies c
            ON c.id=j.company_id

        WHERE j.id=%s
        """,
        (job_id,),
        one=True
    )

    if not job:
        abort(404)

    application = db(
        """
        SELECT *
        FROM cp_applications
        WHERE user_id=%s AND job_id=%s
        """,
        (g.user["id"], job_id),
        one=True
    )

    return render_template(
        "job.html",
        job=job,
        application=application,
        result=match(job)
    )


# ==================================================
# SAVE JOB / MARK AS APPLIED
# ==================================================

@app.post("/jobs/<int:job_id>/track")
@login_required
def track(job_id):
    job = db(
        "SELECT * FROM cp_jobs WHERE id=%s",
        (job_id,),
        one=True
    )

    status = request.form.get("status", "")

    if not job:
        abort(404)

    if status not in ("Saved", "Applied"):
        abort(400)

    if job["deadline"] < date.today():
        flash("The listed deadline has passed.")

    else:
        db(
            """
            INSERT INTO cp_applications
            (user_id, job_id, status)

            VALUES (%s, %s, %s)

            ON DUPLICATE KEY UPDATE
                status=IF(
                    status='Saved' AND %s='Applied',
                    'Applied',
                    status
                )
            """,
            (
                g.user["id"],
                job_id,
                status,
                status
            )
        )

        flash("Your tracker was updated.")

    return redirect(
        url_for("job_detail", job_id=job_id)
    )


# ==================================================
# APPLICATION TRACKING
# ==================================================

def application_rows(saved=False):
    sql = """
        SELECT
            a.*,
            j.title,
            j.kind,
            j.deadline,
            c.name

        FROM cp_applications a

        JOIN cp_jobs j
            ON j.id=a.job_id

        JOIN cp_companies c
            ON c.id=j.company_id

        WHERE a.user_id=%s
    """

    if saved:
        sql += " AND a.status='Saved'"

    sql += " ORDER BY a.updated_at DESC"

    return db(sql, (g.user["id"],))


@app.route("/applications")
@login_required
def applications():
    saved = request.args.get("saved") == "1"

    return render_template(
        "applications.html",
        rows=application_rows(saved),
        saved=saved
    )


@app.post("/applications/<int:item_id>")
@login_required
def update_application(item_id):
    status = request.form.get("status", "")

    notes = request.form.get(
        "notes", ""
    ).strip()

    interview = request.form.get(
        "interview_at", ""
    )

    if status not in STATES or len(notes) > 3000:
        abort(400)

    try:
        interview = (
            datetime.fromisoformat(interview)
            if interview
            else None
        )

    except ValueError:
        abort(400, "Invalid interview date.")

    if status == "Interview" and not interview:
        flash(
            "Select the interview date and time "
            "before saving Interview status."
        )

    else:
        db(
            """
            UPDATE cp_applications

            SET status=%s,
                notes=%s,
                interview_at=%s

            WHERE id=%s AND user_id=%s
            """,
            (
                status,
                notes,
                interview,
                item_id,
                g.user["id"]
            )
        )

        flash("Application updated.")

    return redirect(url_for("applications"))


@app.post("/applications/<int:item_id>/delete")
@login_required
def delete_application(item_id):
    db(
        """
        DELETE FROM cp_applications
        WHERE id=%s AND user_id=%s
        """,
        (item_id, g.user["id"])
    )

    flash("Record removed from your tracker.")

    return redirect(url_for("applications"))


# ==================================================
# COMPANY DIRECTORY
# ==================================================

@app.route("/companies")
@login_required
def companies():
    query = request.args.get("q", "").strip()

    value = f"%{query}%"

    rows = db(
        """
        SELECT *
        FROM cp_companies

        WHERE name LIKE %s
           OR industry LIKE %s
           OR location LIKE %s

        ORDER BY name
        """,
        (value, value, value)
    )

    return render_template(
        "companies.html",
        rows=rows,
        query=query
    )


# ==================================================
# COMPANY PROFILES AND REVIEWS
# ==================================================

@app.route(
    "/companies/<int:company_id>",
    methods=["GET", "POST"]
)
@login_required
def company_detail(company_id):
    company = db(
        "SELECT * FROM cp_companies WHERE id=%s",
        (company_id,),
        one=True
    )

    if not company:
        abort(404)

    if request.method == "POST":
        rating = request.form.get("rating", "")

        comment = request.form.get(
            "comment", ""
        ).strip()

        if (
            rating not in ["1", "2", "3", "4", "5"]
            or not 10 <= len(comment) <= 2000
        ):
            flash(
                "Choose a rating from 1–5 and "
                "write 10–2000 characters."
            )

        else:
            db(
                """
                INSERT INTO cp_reviews
                (user_id, company_id, rating, comment)

                VALUES (%s, %s, %s, %s)

                ON DUPLICATE KEY UPDATE
                    rating=%s,
                    comment=%s
                """,
                (
                    g.user["id"],
                    company_id,
                    int(rating),
                    comment,
                    int(rating),
                    comment
                )
            )

            flash(
                "Review saved. Each account can "
                "update its own review."
            )

        return redirect(
            url_for(
                "company_detail",
                company_id=company_id
            )
        )

    reviews = db(
        """
        SELECT r.*, u.name

        FROM cp_reviews r

        JOIN cp_users u
            ON u.id=r.user_id

        WHERE r.company_id=%s

        ORDER BY r.id DESC
        """,
        (company_id,)
    )

    openings = db(
        """
        SELECT j.*, c.name

        FROM cp_jobs j

        JOIN cp_companies c
            ON c.id=j.company_id

        WHERE j.company_id=%s
          AND j.deadline >= %s
        """,
        (company_id, date.today())
    )

    average = (
        round(
            sum(row["rating"] for row in reviews)
            / len(reviews),
            1
        )
        if reviews
        else None
    )

    return render_template(
        "company.html",
        company=company,
        reviews=reviews,
        jobs=openings,
        average=average
    )


# ==================================================
# CSV EXPORT
# ==================================================

@app.route("/export")
@login_required
def export():
    output = io.StringIO(newline="")
    writer = csv.writer(output)

    writer.writerow([
        "Company",
        "Role",
        "Status",
        "Interview",
        "Notes"
    ])

    for row in application_rows():
        cells = []

        values = [
            row["name"],
            row["title"],
            row["status"],
            row["interview_at"],
            row["notes"]
        ]

        for value in values:
            text = "" if value is None else str(value)

            if text.lstrip().startswith(
                ("=", "+", "-", "@")
            ):
                text = "'" + text

            cells.append(text)

        writer.writerow(cells)

    return send_file(
        io.BytesIO(
            output.getvalue().encode("utf-8-sig")
        ),
        mimetype="text/csv",
        as_attachment=True,
        download_name="my_applications.csv"
    )


# ==================================================
# ADMIN PAGE
# ==================================================

@app.route("/admin", methods=["GET", "POST"])
@login_required
def admin():
    if not g.user["is_admin"]:
        abort(403)

    if request.method == "POST":
        form = request.form

        if form.get("action") == "company":
            name = form.get("name", "").strip()

            industry = form.get(
                "industry", ""
            ).strip()

            location = form.get(
                "location", ""
            ).strip()

            website = form.get(
                "website", ""
            ).strip()

            description = form.get(
                "description", ""
            ).strip()

            valid = (
                all([
                    name,
                    industry,
                    location,
                    description
                ])
                and max(
                    len(name),
                    len(industry),
                    len(location)
                ) <= 100
                and len(description) <= 10000
                and valid_url(website)
            )

            if not valid:
                flash(
                    "Complete all company fields and "
                    "enter an HTTP/HTTPS website."
                )

            else:
                try:
                    db(
                        """
                        INSERT INTO cp_companies
                        (
                            name,
                            industry,
                            location,
                            website,
                            description
                        )

                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        (
                            name,
                            industry,
                            location,
                            website,
                            description
                        )
                    )

                    flash(
                        "Company added. You can now "
                        "publish its opportunities."
                    )

                except mysql.connector.IntegrityError as error:
                    if error.errno != 1062:
                        raise

                    flash(
                        "That company name already exists."
                    )

        elif form.get("action") == "job":
            company_id = form.get("company_id", "")

            title = form.get("title", "").strip()

            location = form.get(
                "location", ""
            ).strip()

            skills = form.get(
                "skills", ""
            ).strip()

            kind = form.get("kind", "")

            description = form.get(
                "description", ""
            ).strip()

            apply_url = form.get(
                "apply_url", ""
            ).strip()

            try:
                deadline = date.fromisoformat(
                    form.get("deadline", "")
                )

                valid_date = deadline >= date.today()

            except ValueError:
                valid_date = False

            company = (
                db(
                    """
                    SELECT id
                    FROM cp_companies
                    WHERE id=%s
                    """,
                    (company_id,),
                    one=True
                )
                if company_id.isdigit()
                else None
            )

            valid = (
                valid_date
                and company
                and 1 <= len(title) <= 150
                and 1 <= len(location) <= 100
                and 1 <= len(skills) <= 3000
                and 1 <= len(description) <= 15000
                and kind in ("Job", "Internship")
                and valid_url(apply_url)
            )

            if not valid:
                flash(
                    "Complete all job fields, including "
                    "a valid deadline and application URL."
                )

            else:
                db(
                    """
                    INSERT INTO cp_jobs
                    (
                        company_id,
                        title,
                        kind,
                        location,
                        skills,
                        description,
                        deadline,
                        apply_url
                    )

                    VALUES (
                        %s, %s, %s, %s,
                        %s, %s, %s, %s
                    )
                    """,
                    (
                        company_id,
                        title,
                        kind,
                        location,
                        skills,
                        description,
                        deadline,
                        apply_url
                    )
                )

                flash(
                    "Opportunity published. Open "
                    "Discover Jobs to view it."
                )

        return redirect(url_for("admin"))

    return render_template(
        "admin.html",
        companies=db(
            "SELECT * FROM cp_companies ORDER BY name"
        )
    )


# ==================================================
# HTML PAGES AND CSS
# ==================================================

PAGES = {

"base.html": """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">

    <meta
        name="viewport"
        content="width=device-width,initial-scale=1"
    >

    <title>CareerPath</title>

    <style>
        * {
            box-sizing: border-box;
        }

        body {
            margin: 0;
            background: #f2f5fc;
            color: #18263e;
            font: 16px/1.6 Arial, sans-serif;
        }

        a {
            color: #3155ca;
            text-decoration: none;
        }

        header {
            background: white;
            border-bottom: 1px solid #dce4ef;
        }

        .wrap {
            width: min(1150px, 94%);
            margin: auto;
        }

        .bar,
        nav,
        .actions {
            display: flex;
            align-items: center;
            gap: 14px;
            flex-wrap: wrap;
        }

        .bar {
            padding: 18px 0;
            justify-content: space-between;
        }

        .brand {
            font-size: 24px;
            font-weight: bold;
            color: #183174;
        }

        nav a {
            font-size: 14px;
        }

        main {
            padding: 28px 0;
        }

        h1,
        h2,
        h3 {
            line-height: 1.25;
        }

        .hero {
            padding: 32px;
            border-radius: 18px;
            background: linear-gradient(
                110deg,
                #182f79,
                #526fec
            );
            color: white;
        }

        .hero p {
            color: #e5ebff;
        }

        .grid {
            display: grid;
            grid-template-columns: repeat(
                auto-fit,
                minmax(250px, 1fr)
            );
            gap: 18px;
            margin: 20px 0;
        }

        .card {
            background: white;
            border: 1px solid #dce4ef;
            border-radius: 14px;
            padding: 24px;
            margin-bottom: 18px;
            min-width: 0;
        }

        .muted {
            color: #5f6c80;
        }

        .big {
            font-size: 34px;
            font-weight: bold;
            color: #3155ca;
        }

        .badge {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 20px;
            background: #edf1ff;
            color: #29489e;
            font-size: 13px;
        }

        .button,
        button {
            display: inline-block;
            background: #3155ca;
            color: white;
            border: 0;
            border-radius: 8px;
            padding: 10px 15px;
            font: inherit;
            cursor: pointer;
        }

        .button:hover,
        button:hover {
            background: #213d9e;
        }

        .secondary {
            background: #eaf0ff;
            color: #29489e;
        }

        .danger {
            background: #b32840;
        }

        input,
        select,
        textarea {
            display: block;
            width: 100%;
            padding: 11px;
            border: 1px solid #bac7da;
            border-radius: 7px;
            font: inherit;
            margin: 5px 0 15px;
            background: white;
            color: #19263e;
        }

        label {
            font-size: 14px;
            font-weight: bold;
        }

        textarea {
            resize: vertical;
        }

        .notice {
            padding: 12px 18px;
            background: #e8efff;
            border: 1px solid #bdcdf8;
            border-radius: 8px;
            margin-bottom: 15px;
        }

        .pre {
            white-space: pre-wrap;
            overflow-wrap: anywhere;
        }

        .small {
            font-size: 13px;
        }

        .auth {
            max-width: 460px;
            margin: 25px auto;
        }

        .inline {
            display: inline;
        }

        .inline button {
            padding: 6px 10px;
        }

        progress {
            width: 100%;
            height: 14px;
            accent-color: #3155ca;
        }

        footer {
            text-align: center;
            color: #5f6c80;
            padding: 20px;
        }

        :focus-visible {
            outline: 3px solid #88aaff;
            outline-offset: 3px;
        }

        @media (max-width: 650px) {
            .bar {
                align-items: flex-start;
                flex-direction: column;
            }

            .hero {
                padding: 23px;
            }
        }
    </style>
</head>

<body>

<header>
    <div class="wrap bar">
        <a class="brand" href="{{ url_for('dashboard') }}">
            CareerPath
        </a>

        <nav>
            {% if g.user %}

                <a href="{{ url_for('dashboard') }}">
                    Dashboard
                </a>

                <a href="{{ url_for('jobs') }}">
                    Discover Jobs
                </a>

                <a href="{{ url_for('companies') }}">
                    Companies
                </a>

                <a href="{{ url_for('applications', saved=1) }}">
                    Saved Jobs
                </a>

                <a href="{{ url_for('applications') }}">
                    Applications
                </a>

                <a href="{{ url_for('profile') }}">
                    Profile
                </a>

                {% if g.user.is_admin %}
                    <a href="{{ url_for('admin') }}">
                        Admin
                    </a>
                {% endif %}

                <form
                    class="inline"
                    method="post"
                    action="{{ url_for('logout') }}"
                >
                    <input
                        type="hidden"
                        name="csrf"
                        value="{{ csrf() }}"
                    >

                    <button>Sign out</button>
                </form>

            {% else %}

                <a href="{{ url_for('login') }}">
                    Sign in
                </a>

                <a href="{{ url_for('register') }}">
                    Register
                </a>

            {% endif %}
        </nav>
    </div>
</header>

<main class="wrap">

    {% for message in get_flashed_messages() %}
        <div class="notice" role="status">
            {{ message }}
        </div>
    {% endfor %}

    {% block content %}{% endblock %}

</main>

<footer>
    CareerPath · Discover. Prepare. Apply.
</footer>

</body>
</html>
""",

"auth.html": """
{% extends 'base.html' %}

{% block content %}

<section class="card auth">
    <h1>
        {{ 'Create your account' if registering else 'Welcome back' }}
    </h1>

    <p class="muted">
        Your career workspace starts here.
    </p>

    <form method="post">
        <input type="hidden" name="csrf" value="{{ csrf() }}">

        {% if registering %}
            <label>
                Name
                <input
                    name="name"
                    maxlength="80"
                    required
                >
            </label>
        {% endif %}

        <label>
            Email
            <input
                type="email"
                name="email"
                maxlength="180"
                required
            >
        </label>

        <label>
            Password
            <input
                type="password"
                name="password"
                minlength="8"
                maxlength="128"
                autocomplete="{{ 'new-password' if registering else 'current-password' }}"
                required
            >
        </label>

        <button>
            {{ 'Create account' if registering else 'Sign in' }}
        </button>
    </form>

    <p>
        <a href="{{ url_for('login' if registering else 'register') }}">
            {{ 'Already registered? Sign in' if registering else 'New here? Register' }}
        </a>
    </p>
</section>

{% endblock %}
""",

"dashboard.html": """
{% extends 'base.html' %}

{% block content %}

<section class="hero">
    <h1>Your next step, {{ g.user.name }}.</h1>

    <p>
        Find opportunities, understand skill gaps,
        and keep interviews on schedule.
    </p>

    <a class="button secondary" href="{{ url_for('jobs') }}">
        Discover opportunities
    </a>
</section>

<div class="grid">
    {% for state in ['Saved', 'Applied', 'Interview', 'Selected'] %}
        <section class="card">
            <span class="muted">{{ state }}</span>

            <div class="big">
                {{ counts.get(state, 0) }}
            </div>
        </section>
    {% endfor %}
</div>

{% if not g.user.skills %}
    <div class="notice">
        Add your skills to see job matches.

        <a href="{{ url_for('profile') }}">
            Complete profile →
        </a>
    </div>
{% endif %}

<div class="grid">
    <section class="card">
        <h2>Upcoming interviews</h2>

        {% for item in interviews %}
            <p>
                <strong>{{ item.title }}</strong><br>

                {{ item.name }} ·
                {{ item.interview_at.strftime('%d %b %Y, %I:%M %p') }}
            </p>
        {% else %}
            <p class="muted">
                No upcoming interviews scheduled.
            </p>
        {% endfor %}
    </section>

    <section class="card">
        <h2>Saved jobs closing this week</h2>

        {% for item in deadlines %}
            <p>
                <a href="{{ url_for('job_detail', job_id=item.id) }}">
                    {{ item.title }}
                </a><br>

                {{ item.name }} · Closes {{ item.deadline }}
            </p>
        {% else %}
            <p class="muted">
                No saved jobs closing in the next seven days.
            </p>
        {% endfor %}
    </section>
</div>

<p class="muted small">
    Dates and interview times use your computer's
    timezone when running locally.
</p>

{% endblock %}
""",

"profile.html": """
{% extends 'base.html' %}

{% block content %}

<section class="card">
    <h1>Your profile</h1>

    <form method="post">
        <input type="hidden" name="csrf" value="{{ csrf() }}">

        <label>
            Education
            <input
                name="education"
                value="{{ g.user.education }}"
                maxlength="150"
                placeholder="BCA"
            >
        </label>

        <label>
            Preferred location
            <input
                name="location"
                value="{{ g.user.location }}"
                maxlength="100"
                placeholder="Trivandrum"
            >
        </label>

        <label>
            Skills, separated by commas
            <textarea
                name="skills"
                rows="4"
                maxlength="3000"
                placeholder="Python, MySQL, HTML"
            >{{ g.user.skills or '' }}</textarea>
        </label>

        <button>Save profile</button>
    </form>

    <p class="muted">
        Matching compares skill names with each
        job's requirements. It does not predict selection.
    </p>
</section>

{% endblock %}
""",

"cards.html": """
<div class="grid">
    {% for job in jobs %}
        {% set result = match(job) %}

        <article class="card">
            <span class="badge">{{ job.kind }}</span>

            <h2>
                <a href="{{ url_for('job_detail', job_id=job.id) }}">
                    {{ job.title }}
                </a>
            </h2>

            <p>{{ job.name }} · {{ job.location }}</p>

            <p class="muted">
                Required: {{ job.skills }}
            </p>

            {% if g.user.skills and result.percent is not none %}
                <p>
                    {{ result.percent }}% of listed skills matched
                </p>

                <progress
                    value="{{ result.percent }}"
                    max="100"
                    aria-label="Skills matched"
                ></progress>
            {% endif %}

            <p class="small muted">
                Deadline: {{ job.deadline }}
            </p>

            <a
                class="button"
                href="{{ url_for('job_detail', job_id=job.id) }}"
            >
                View opportunity
            </a>
        </article>

    {% else %}

        <section class="card">
            <h2>No opportunities found</h2>

            <p>
                Try another search. Administrators can
                publish listings from the Admin page.
            </p>
        </section>

    {% endfor %}
</div>
""",

"jobs.html": """
{% extends 'base.html' %}

{% block content %}

<h1>Discover opportunities</h1>

<form class="card" method="get">
    <div class="grid">
        <label>
            Role, company, or skill
            <input
                name="q"
                value="{{ query }}"
                placeholder="Python or company name"
            >
        </label>

        <label>
            Location
            <input
                name="location"
                value="{{ location }}"
                placeholder="City or Remote"
            >
        </label>

        <label>
            Type
            <select name="kind">
                <option value="">All types</option>

                {% for item in ['Job', 'Internship'] %}
                    <option {% if kind == item %}selected{% endif %}>
                        {{ item }}
                    </option>
                {% endfor %}
            </select>
        </label>
    </div>

    <button>Search</button>

    <a href="{{ url_for('jobs') }}">Clear</a>
</form>

{% include 'cards.html' %}

{% endblock %}
""",

"job.html": """
{% extends 'base.html' %}

{% block content %}

<section class="hero">
    <span>{{ job.kind }} · {{ job.location }}</span>

    <h1>{{ job.title }}</h1>

    <a
        class="button secondary"
        href="{{ url_for('company_detail', company_id=job.company_id) }}"
    >
        {{ job.name }} · Company profile
    </a>
</section>

<div class="grid">
    <section class="card">
        <h2>About the opportunity</h2>

        <p class="pre">{{ job.description }}</p>

        <h3>Required skills</h3>
        <p>{{ job.skills }}</p>

        <p>Deadline: {{ job.deadline }}</p>

        {% if job.deadline >= today %}

            <a
                class="button"
                href="{{ job.apply_url }}"
                target="_blank"
                rel="noopener noreferrer"
            >
                Open employer application ↗
            </a>

            <p class="muted">
                Submit on the employer's website,
                then confirm your application here.
            </p>

            <div class="actions">
                {% if not application %}
                    <form
                        method="post"
                        action="{{ url_for('track', job_id=job.id) }}"
                    >
                        <input
                            type="hidden"
                            name="csrf"
                            value="{{ csrf() }}"
                        >

                        <input
                            type="hidden"
                            name="status"
                            value="Saved"
                        >

                        <button class="secondary">
                            Save job
                        </button>
                    </form>
                {% endif %}

                {% if not application or application.status == 'Saved' %}
                    <form
                        method="post"
                        action="{{ url_for('track', job_id=job.id) }}"
                    >
                        <input
                            type="hidden"
                            name="csrf"
                            value="{{ csrf() }}"
                        >

                        <input
                            type="hidden"
                            name="status"
                            value="Applied"
                        >

                        <button>
                            I have submitted my application
                        </button>
                    </form>
                {% endif %}
            </div>

        {% else %}

            <p class="notice">
                The listed deadline has passed.
            </p>

        {% endif %}

        {% if application %}
            <p>
                Tracker status:
                <span class="badge">
                    {{ application.status }}
                </span>
            </p>
        {% endif %}
    </section>

    <aside class="card">
        <h2>Your skill comparison</h2>

        {% if g.user.skills and result.percent is not none %}

            <div class="big">
                {{ result.percent }}%
            </div>

            <progress
                value="{{ result.percent }}"
                max="100"
                aria-label="Skills matched"
            ></progress>

            <h3>Matching skills</h3>

            <p>
                {{ result.matched | join(', ') or 'None yet' }}
            </p>

            <h3>Skills to develop</h3>

            <p>
                {{ result.missing | join(', ') or 'All listed skills match' }}
            </p>

        {% else %}

            <p>
                Complete your skills profile to see a comparison.
            </p>

        {% endif %}

        <a href="{{ url_for('profile') }}">
            Update profile →
        </a>

        <p class="small muted">
            This measures skill names, not experience,
            qualifications, or hiring probability.
        </p>
    </aside>
</div>

{% endblock %}
""",

"applications.html": """
{% extends 'base.html' %}

{% block content %}

<h1>
    {{ 'Saved opportunities' if saved else 'My application tracker' }}
</h1>

<p>
    <a class="button secondary" href="{{ url_for('export') }}">
        Download my CSV
    </a>
</p>

{% for item in rows %}

    <section class="card">
        <span class="badge">{{ item.status }}</span>

        <h2>
            <a href="{{ url_for('job_detail', job_id=item.job_id) }}">
                {{ item.title }}
            </a>
        </h2>

        <p>
            {{ item.name }} · Deadline {{ item.deadline }}
        </p>

        <form
            method="post"
            action="{{ url_for('update_application', item_id=item.id) }}"
        >
            <input
                type="hidden"
                name="csrf"
                value="{{ csrf() }}"
            >

            <div class="grid">
                <label>
                    Status
                    <select name="status">
                        {% for state in states %}
                            <option
                                {% if state == item.status %}selected{% endif %}
                            >
                                {{ state }}
                            </option>
                        {% endfor %}
                    </select>
                </label>

                <label>
                    Interview date and time
                    <input
                        type="datetime-local"
                        name="interview_at"
                        value="{{ item.interview_at.strftime('%Y-%m-%dT%H:%M') if item.interview_at else '' }}"
                    >
                </label>
            </div>

            <label>
                Notes
                <textarea
                    name="notes"
                    rows="3"
                    maxlength="3000"
                >{{ item.notes or '' }}</textarea>
            </label>

            <button>Save changes</button>
        </form>

        <form
            method="post"
            action="{{ url_for('delete_application', item_id=item.id) }}"
            onsubmit="return confirm('Remove this record from your tracker?')"
        >
            <input
                type="hidden"
                name="csrf"
                value="{{ csrf() }}"
            >

            <p>
                <button class="danger">
                    Remove record
                </button>
            </p>
        </form>
    </section>

{% else %}

    <section class="card">
        <p>No records yet.</p>

        <a href="{{ url_for('jobs') }}">
            Discover opportunities →
        </a>
    </section>

{% endfor %}

{% endblock %}
""",

"companies.html": """
{% extends 'base.html' %}

{% block content %}

<h1>Explore companies</h1>

<form class="card" method="get">
    <label>
        Name, industry, or location
        <input name="q" value="{{ query }}">
    </label>

    <button>Search</button>
</form>

<div class="grid">
    {% for company in rows %}

        <article class="card">
            <h2>{{ company.name }}</h2>

            <p>
                {{ company.industry }} · {{ company.location }}
            </p>

            <p>
                {{ company.description | truncate(150) }}
            </p>

            <a
                class="button"
                href="{{ url_for('company_detail', company_id=company.id) }}"
            >
                Profile, openings & reviews
            </a>
        </article>

    {% else %}

        <section class="card">
            <p>
                No companies found. An administrator
                can add company profiles.
            </p>
        </section>

    {% endfor %}
</div>

{% endblock %}
""",

"company.html": """
{% extends 'base.html' %}

{% block content %}

<section class="hero">
    <h1>{{ company.name }}</h1>

    <p>
        {{ company.industry }} · {{ company.location }}
    </p>

    <a
        class="button secondary"
        href="{{ company.website }}"
        target="_blank"
        rel="noopener noreferrer"
    >
        Company website ↗
    </a>
</section>

<section class="card">
    <h2>About the company</h2>

    <p class="pre">{{ company.description }}</p>
</section>

<h2>Listed openings</h2>

{% include 'cards.html' %}

<section class="card">
    <h2>
        Community reviews ·
        {{ average|string + '/5' if average is not none else 'Not rated' }}
    </h2>

    <p class="muted">
        User-submitted experiences are not independently verified.
    </p>

    {% for review in reviews %}
        <hr>

        <p>
            <strong>{{ review.name }}</strong>
            · {{ review.rating }}/5
        </p>

        <p class="pre">{{ review.comment }}</p>

    {% else %}

        <p>No reviews yet.</p>

    {% endfor %}
</section>

<section class="card">
    <h2>Share your experience</h2>

    <p>
        Submitting again updates your existing review
        for this company.
    </p>

    <form method="post">
        <input
            type="hidden"
            name="csrf"
            value="{{ csrf() }}"
        >

        <label>
            Rating
            <select name="rating">
                {% for number in range(1, 6) %}
                    <option value="{{ number }}">
                        {{ number }} out of 5
                    </option>
                {% endfor %}
            </select>
        </label>

        <label>
            Your experience
            <textarea
                name="comment"
                rows="4"
                minlength="10"
                maxlength="2000"
                required
            ></textarea>
        </label>

        <button>Save review</button>
    </form>
</section>

{% endblock %}
""",

"admin.html": """
{% extends 'base.html' %}

{% block content %}

<h1>Administrator workspace</h1>

<p class="muted">
    Publish accurate company details and current employer
    application links. Label practice listings as demonstration data.
</p>

<div class="grid">
    <section class="card">
        <h2>1. Add company</h2>

        <form method="post">
            <input
                type="hidden"
                name="csrf"
                value="{{ csrf() }}"
            >

            <input
                type="hidden"
                name="action"
                value="company"
            >

            <label>
                Company name
                <input name="name" maxlength="100" required>
            </label>

            <label>
                Industry
                <input name="industry" maxlength="100" required>
            </label>

            <label>
                Location
                <input name="location" maxlength="100" required>
            </label>

            <label>
                Website
                <input
                    type="url"
                    name="website"
                    maxlength="500"
                    required
                >
            </label>

            <label>
                Description
                <textarea
                    name="description"
                    rows="5"
                    maxlength="10000"
                    required
                ></textarea>
            </label>

            <button>Add company</button>
        </form>
    </section>

    <section class="card">
        <h2>2. Publish opportunity</h2>

        {% if companies %}

            <form method="post">
                <input
                    type="hidden"
                    name="csrf"
                    value="{{ csrf() }}"
                >

                <input
                    type="hidden"
                    name="action"
                    value="job"
                >

                <label>
                    Company
                    <select name="company_id">
                        {% for company in companies %}
                            <option value="{{ company.id }}">
                                {{ company.name }}
                            </option>
                        {% endfor %}
                    </select>
                </label>

                <label>
                    Role
                    <input name="title" maxlength="150" required>
                </label>

                <label>
                    Type
                    <select name="kind">
                        <option>Job</option>
                        <option>Internship</option>
                    </select>
                </label>

                <label>
                    Job location
                    <input
                        name="location"
                        maxlength="100"
                        required
                    >
                </label>

                <label>
                    Skills, separated by commas
                    <input
                        name="skills"
                        maxlength="3000"
                        placeholder="Python, MySQL, Flask"
                        required
                    >
                </label>

                <label>
                    Description and eligibility
                    <textarea
                        name="description"
                        rows="5"
                        maxlength="15000"
                        required
                    ></textarea>
                </label>

                <label>
                    Deadline
                    <input
                        type="date"
                        name="deadline"
                        min="{{ today }}"
                        required
                    >
                </label>

                <label>
                    Employer application URL
                    <input
                        type="url"
                        name="apply_url"
                        maxlength="500"
                        required
                    >
                </label>

                <button>Publish opportunity</button>
            </form>

        {% else %}

            <p>Add a company first.</p>

        {% endif %}
    </section>
</div>

{% endblock %}
"""
}



app.jinja_loader = DictLoader(PAGES)


# ==================================================
# STARTUP
# ==================================================

def start():
    for attempt in range(3):

        if not os.getenv("DB_PASSWORD"):
            os.environ["DB_PASSWORD"] = getpass(
                "Enter your MySQL password: "
            )

        try:
            initialize()
            break

        except mysql.connector.Error as error:

            if error.errno == 1045:
                print(
                    "MySQL rejected the login. "
                    "Use the password for your MySQL account, "
                    "not your website account."
                )

                os.environ.pop("DB_PASSWORD", None)

                if attempt == 2:
                    print(
                        "Stopped after three attempts. "
                        "Check the login in MySQL Workbench."
                    )
                    return

            elif error.errno == 1049:
                print(
                    "Database missing. Run "
                    "CREATE DATABASE job_tracker; "
                    "in MySQL Workbench."
                )
                return

            else:
                print(
                    "MySQL connection/setup error:",
                    error
                )
                return

    if (
        len(sys.argv) == 3
        and sys.argv[1] == "--make-admin"
    ):
        email = sys.argv[2].strip().lower()

        user = db(
            "SELECT id FROM cp_users WHERE email=%s",
            (email,),
            one=True
        )

        if user:
            db(
                """
                UPDATE cp_users
                SET is_admin=TRUE
                WHERE id=%s
                """,
                (user["id"],)
            )

            print(
                "Admin access enabled. "
                "Run python app.py and sign in."
            )

        else:
            print(
                "Account not found. Register on the "
                "website first, then use that same email."
            )

        return

    print(
        "Open registration: "
        "http://127.0.0.1:5001/register"
    )

    app.run(
        host="127.0.0.1",
        port=5001,
        debug=False
    )


if __name__ == "__main__":
    start()