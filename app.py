import calendar
import io
import json
import os
import sqlite3
from datetime import date, datetime
from functools import wraps

from flask import Flask, Response, flash, jsonify, redirect, render_template, request, session, url_for
from sqlalchemy import extract

from models import (
    CATEGORIES, COMPANY_TYPES, CREDENTIAL_TYPES, PROJECT_TYPES, STATUSES,
    Company, Credential, LogEntry, Project, User, db,
)

app = Flask(__name__)
app.secret_key = "worklog-dev-secret-change-me"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///worklog.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db.init_app(app)


# ---------- Lightweight migration (adds new columns to an existing DB) ----------

def _migrate_sqlite():
    db_path = os.path.join(app.instance_path, "worklog.db")
    if not os.path.exists(db_path):
        return
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("PRAGMA table_info(log_entry)")
    cols = [row[1] for row in cur.fetchall()]
    if "due_date" not in cols:
        cur.execute("ALTER TABLE log_entry ADD COLUMN due_date DATE")
        conn.commit()
    conn.close()


with app.app_context():
    os.makedirs(app.instance_path, exist_ok=True)
    _migrate_sqlite()
    db.create_all()


# ---------- Secret encryption (per-project credential vault) ----------

def _load_fernet():
    from cryptography.fernet import Fernet

    key_path = os.path.join(app.instance_path, "secret.key")
    if not os.path.exists(key_path):
        with open(key_path, "wb") as fh:
            fh.write(Fernet.generate_key())
    with open(key_path, "rb") as fh:
        key = fh.read().strip()
    return Fernet(key)


_fernet = None


def get_fernet():
    global _fernet
    if _fernet is None:
        _fernet = _load_fernet()
    return _fernet


def encrypt_secret(raw_value):
    return get_fernet().encrypt(raw_value.encode("utf-8")).decode("utf-8")


def decrypt_secret(token):
    try:
        return get_fernet().decrypt(token.encode("utf-8")).decode("utf-8")
    except Exception:
        return "(could not decrypt — value may predate the current secret key)"


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return wrapper


def get_active_company():
    """The company the user has pinned in the header switcher, if any."""
    cid = session.get("active_company_id")
    if not cid:
        return None
    return Company.query.filter_by(id=cid, user_id=session.get("user_id")).first()


@app.context_processor
def inject_globals():
    all_companies = []
    if session.get("user_id"):
        all_companies = Company.query.filter_by(user_id=session["user_id"]).order_by(Company.name).all()
    return dict(
        current_user_name=session.get("user_name"),
        categories=CATEGORIES,
        statuses=STATUSES,
        company_types=COMPANY_TYPES,
        project_types=PROJECT_TYPES,
        credential_types=CREDENTIAL_TYPES,
        today_iso=date.today().isoformat(),
        nav_companies=all_companies,
        active_company=get_active_company(),
    )


# ---------- Auth ----------

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not email or not password:
            flash("Enter both your email and password.", "error")
            return redirect(url_for("login"))

        user = User.query.filter_by(email=email).first()
        if not user or not user.check_password(password):
            flash("Incorrect email or password.", "error")
            return redirect(url_for("login"))

        session["user_id"] = user.id
        session["user_name"] = user.name
        return redirect(url_for("dashboard"))

    return render_template("login.html")


@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if not name or not email or not password:
            flash("Name, email, and password are all required.", "error")
            return redirect(url_for("signup"))

        if password != confirm:
            flash("Passwords don't match.", "error")
            return redirect(url_for("signup"))

        if len(password) < 6:
            flash("Password should be at least 6 characters.", "error")
            return redirect(url_for("signup"))

        if User.query.filter_by(email=email).first():
            flash("An account with that email already exists. Try signing in instead.", "error")
            return redirect(url_for("login"))

        user = User(name=name, email=email)
        user.set_password(password)
        db.session.add(user)
        db.session.commit()

        session["user_id"] = user.id
        session["user_name"] = user.name
        flash("Account created.", "success")
        return redirect(url_for("dashboard"))

    return render_template("signup.html")


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- Company switcher (keeps the UI from mixing clients together) ----------

@app.route("/company/switch/<int:company_id>")
@login_required
def switch_company(company_id):
    if company_id == 0:
        session.pop("active_company_id", None)
    else:
        company = Company.query.filter_by(id=company_id, user_id=session["user_id"]).first()
        if company:
            session["active_company_id"] = company.id
    return redirect(request.args.get("next") or request.referrer or url_for("dashboard"))


# ---------- Dashboard ----------

@app.route("/")
@login_required
def dashboard():
    user_id = session["user_id"]
    active_company = get_active_company()

    recent_q = LogEntry.query.join(Project).join(Company).filter(Company.user_id == user_id)
    projects_q = Project.query.join(Company).filter(Company.user_id == user_id)
    if active_company:
        recent_q = recent_q.filter(Company.id == active_company.id)
        projects_q = projects_q.filter(Company.id == active_company.id)

    recent = recent_q.order_by(LogEntry.date.desc(), LogEntry.id.desc()).limit(12).all()
    projects = projects_q.order_by(Company.name, Project.name).all()

    upcoming_q = (
        LogEntry.query.join(Project).join(Company)
        .filter(Company.user_id == user_id, LogEntry.due_date.isnot(None), LogEntry.status != "Completed")
    )
    if active_company:
        upcoming_q = upcoming_q.filter(Company.id == active_company.id)
    upcoming = upcoming_q.order_by(LogEntry.due_date.asc()).limit(8).all()

    today = date.today()
    month_count_q = LogEntry.query.join(Project).join(Company).filter(
        Company.user_id == user_id,
        extract("year", LogEntry.date) == today.year,
        extract("month", LogEntry.date) == today.month,
    )
    if active_company:
        month_count_q = month_count_q.filter(Company.id == active_company.id)
    month_count = month_count_q.count()

    company_count = Company.query.filter_by(user_id=user_id).count()
    project_count = len(projects)

    return render_template(
        "dashboard.html",
        recent=recent,
        projects=projects,
        upcoming=upcoming,
        month_count=month_count,
        company_count=company_count,
        project_count=project_count,
        today=today.isoformat(),
    )


# ---------- Companies ----------

@app.route("/companies", methods=["GET", "POST"])
@login_required
def companies():
    user_id = session["user_id"]

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        ctype = request.form.get("type", "Employer")
        if name:
            db.session.add(Company(name=name, type=ctype, user_id=user_id))
            db.session.commit()
            flash(f'Added "{name}".', "success")
        else:
            flash("Company name is required.", "error")
        return redirect(url_for("companies"))

    all_companies = (
        Company.query.filter_by(user_id=user_id).order_by(Company.name).all()
    )
    return render_template("companies.html", companies=all_companies)


@app.route("/companies/<int:company_id>/edit", methods=["POST"])
@login_required
def edit_company(company_id):
    company = Company.query.get_or_404(company_id)
    if company.user_id != session["user_id"]:
        return redirect(url_for("companies"))

    name = request.form.get("name", "").strip()
    ctype = request.form.get("type", company.type)

    if name:
        company.name = name
        company.type = ctype
        db.session.commit()
        flash(f'Updated "{company.name}".', "success")
    else:
        flash("Company name is required.", "error")
    return redirect(url_for("companies"))


@app.route("/companies/<int:company_id>/delete", methods=["POST"])
@login_required
def delete_company(company_id):
    company = Company.query.get_or_404(company_id)
    if company.user_id == session["user_id"]:
        db.session.delete(company)
        db.session.commit()
        if session.get("active_company_id") == company.id:
            session.pop("active_company_id", None)
        flash(f'Removed "{company.name}" and its projects.', "success")
    return redirect(url_for("companies"))


# ---------- Projects ----------

@app.route("/projects", methods=["GET", "POST"])
@login_required
def projects():
    user_id = session["user_id"]
    all_companies = Company.query.filter_by(user_id=user_id).order_by(Company.name).all()
    active_company = get_active_company()

    if request.method == "POST":
        name = request.form.get("name", "").strip()
        company_id = request.form.get("company_id")
        ptype = request.form.get("type", "Project")
        platform = request.form.get("platform", "").strip()

        if not all_companies:
            flash("Add a company first before creating a project.", "error")
            return redirect(url_for("companies"))

        if name and company_id:
            db.session.add(
                Project(name=name, company_id=company_id, type=ptype, platform=platform)
            )
            db.session.commit()
            flash(f'Added project "{name}".', "success")
        else:
            flash("Project name and company are required.", "error")
        return redirect(url_for("projects"))

    projects_q = Project.query.join(Company).filter(Company.user_id == user_id)
    if active_company:
        projects_q = projects_q.filter(Company.id == active_company.id)
    all_projects = projects_q.order_by(Company.name, Project.name).all()

    grouped_projects = {}
    for p in all_projects:
        grouped_projects.setdefault(p.company, []).append(p)

    return render_template(
        "projects.html",
        grouped_projects=grouped_projects,
        companies=all_companies,
    )


@app.route("/projects/<int:project_id>/edit", methods=["POST"])
@login_required
def edit_project(project_id):
    project = Project.query.get_or_404(project_id)
    if project.company.user_id != session["user_id"]:
        return redirect(url_for("projects"))

    name = request.form.get("name", "").strip()
    company_id = request.form.get("company_id")
    ptype = request.form.get("type", project.type)
    platform = request.form.get("platform", "").strip()

    valid_company = Company.query.filter_by(id=company_id, user_id=session["user_id"]).first()

    if name and valid_company:
        project.name = name
        project.company_id = valid_company.id
        project.type = ptype
        project.platform = platform
        db.session.commit()
        flash(f'Updated project "{project.name}".', "success")
    else:
        flash("Project name and a valid company are required.", "error")
    return redirect(url_for("projects"))


@app.route("/projects/<int:project_id>")
@login_required
def project_detail(project_id):
    project = Project.query.get_or_404(project_id)
    if project.company.user_id != session["user_id"]:
        return redirect(url_for("projects"))

    entries = (
        LogEntry.query.filter_by(project_id=project_id)
        .order_by(LogEntry.date.desc(), LogEntry.id.desc())
        .all()
    )
    return render_template("project_detail.html", project=project, entries=entries)


@app.route("/projects/<int:project_id>/delete", methods=["POST"])
@login_required
def delete_project(project_id):
    project = Project.query.get_or_404(project_id)
    if project.company.user_id == session["user_id"]:
        db.session.delete(project)
        db.session.commit()
        flash(f'Removed project "{project.name}".', "success")
    return redirect(url_for("projects"))


# ---------- Credential vault (per project) ----------

def _owned_project_or_none(project_id):
    project = Project.query.get_or_404(project_id)
    if project.company.user_id != session["user_id"]:
        return None
    return project


@app.route("/projects/<int:project_id>/credentials/new", methods=["POST"])
@login_required
def add_credential(project_id):
    project = _owned_project_or_none(project_id)
    if not project:
        return redirect(url_for("projects"))

    cred_type = request.form.get("cred_type", "Other")
    label = request.form.get("label", "").strip()
    username = request.form.get("username", "").strip()
    secret = request.form.get("secret", "")
    url_val = request.form.get("url", "").strip()
    notes = request.form.get("notes", "").strip()

    if label and secret:
        db.session.add(
            Credential(
                project_id=project.id,
                cred_type=cred_type,
                label=label,
                username=username,
                secret_encrypted=encrypt_secret(secret),
                url=url_val,
                notes=notes,
            )
        )
        db.session.commit()
        flash(f'Saved credential "{label}".', "success")
    else:
        flash("A label and the secret value are required.", "error")
    return redirect(url_for("project_detail", project_id=project.id))


@app.route("/credentials/<int:cred_id>/edit", methods=["POST"])
@login_required
def edit_credential(cred_id):
    cred = Credential.query.get_or_404(cred_id)
    if cred.project.company.user_id != session["user_id"]:
        return redirect(url_for("projects"))

    cred_type = request.form.get("cred_type", cred.cred_type)
    label = request.form.get("label", "").strip()
    username = request.form.get("username", "").strip()
    secret = request.form.get("secret", "")
    url_val = request.form.get("url", "").strip()
    notes = request.form.get("notes", "").strip()

    if label:
        cred.cred_type = cred_type
        cred.label = label
        cred.username = username
        cred.url = url_val
        cred.notes = notes
        if secret:
            cred.secret_encrypted = encrypt_secret(secret)
        db.session.commit()
        flash(f'Updated credential "{label}".', "success")
    else:
        flash("A label is required.", "error")
    return redirect(url_for("project_detail", project_id=cred.project_id))


@app.route("/credentials/<int:cred_id>/delete", methods=["POST"])
@login_required
def delete_credential(cred_id):
    cred = Credential.query.get_or_404(cred_id)
    if cred.project.company.user_id == session["user_id"]:
        project_id = cred.project_id
        db.session.delete(cred)
        db.session.commit()
        flash("Credential removed.", "success")
        return redirect(url_for("project_detail", project_id=project_id))
    return redirect(url_for("projects"))


@app.route("/credentials/<int:cred_id>/reveal")
@login_required
def reveal_credential(cred_id):
    cred = Credential.query.get_or_404(cred_id)
    if cred.project.company.user_id != session["user_id"]:
        return jsonify({"error": "forbidden"}), 403
    return jsonify({"value": decrypt_secret(cred.secret_encrypted)})


# ---------- Log entries ----------

@app.route("/log/new", methods=["GET", "POST"])
@login_required
def log_new():
    user_id = session["user_id"]
    all_projects = (
        Project.query.join(Company)
        .filter(Company.user_id == user_id)
        .order_by(Company.name, Project.name)
        .all()
    )

    preselect_project = request.args.get("project_id", type=int)
    active_company = get_active_company()
    if preselect_project is None and active_company and active_company.projects:
        preselect_project = active_company.projects[0].id

    if request.method == "POST":
        project_id = request.form.get("project_id")
        entry_date = request.form.get("date")
        due_date_raw = request.form.get("due_date", "").strip()
        category = request.form.get("category", "Other")
        description = request.form.get("description", "").strip()
        status = request.form.get("status", "Completed")

        if not all_projects:
            flash("Add a project first before logging work.", "error")
            return redirect(url_for("projects"))

        if project_id and entry_date and description:
            project = Project.query.get(project_id)
            if project and project.company.user_id == user_id:
                db.session.add(
                    LogEntry(
                        project_id=project_id,
                        date=datetime.strptime(entry_date, "%Y-%m-%d").date(),
                        due_date=datetime.strptime(due_date_raw, "%Y-%m-%d").date() if due_date_raw else None,
                        category=category,
                        description=description,
                        status=status,
                    )
                )
                db.session.commit()
                flash("Logged.", "success")
                return redirect(url_for("dashboard"))
        flash("Project, date and description are all required.", "error")

    return render_template(
        "log_new.html",
        projects=all_projects,
        today=date.today().isoformat(),
        preselect_project=preselect_project,
    )


@app.route("/log/bulk", methods=["GET", "POST"])
@login_required
def log_bulk():
    user_id = session["user_id"]
    all_projects = (
        Project.query.join(Company)
        .filter(Company.user_id == user_id)
        .order_by(Company.name, Project.name)
        .all()
    )

    preselect_project = request.args.get("project_id", type=int)
    active_company = get_active_company()
    if preselect_project is None and active_company and active_company.projects:
        preselect_project = active_company.projects[0].id

    if request.method == "POST":
        project_id = request.form.get("project_id")
        entry_date = request.form.get("date")
        due_date_raw = request.form.get("due_date", "").strip()
        default_category = request.form.get("category", "Action Item")
        default_status = request.form.get("status", "Completed")
        raw_items = request.form.get("items", "")

        if not all_projects:
            flash("Add a project first before logging work.", "error")
            return redirect(url_for("projects"))

        project = Project.query.get(project_id) if project_id else None
        if not (project and project.company.user_id == user_id) or not entry_date:
            flash("Project and date are required.", "error")
            return redirect(url_for("log_bulk"))

        parsed_date = datetime.strptime(entry_date, "%Y-%m-%d").date()
        parsed_due = datetime.strptime(due_date_raw, "%Y-%m-%d").date() if due_date_raw else None

        # Build a lookup so a line can override the category by prefixing it,
        # e.g. "Bug Fix: the login button was throwing a 500"
        category_lookup = {c.lower(): c for c in CATEGORIES}

        lines = [ln.strip() for ln in raw_items.splitlines() if ln.strip()]
        created = 0
        for line in lines:
            # strip a leading bullet/number if the person pasted a list
            cleaned = line.lstrip("-*• ").strip()
            cleaned = cleaned.lstrip("0123456789.) ").strip() if cleaned[:1].isdigit() else cleaned

            category = default_category
            description = cleaned
            if ":" in cleaned:
                prefix, rest = cleaned.split(":", 1)
                match = category_lookup.get(prefix.strip().lower())
                if match and rest.strip():
                    category = match
                    description = rest.strip()

            if description:
                db.session.add(
                    LogEntry(
                        project_id=project.id,
                        date=parsed_date,
                        due_date=parsed_due,
                        category=category,
                        description=description,
                        status=default_status,
                    )
                )
                created += 1

        if created:
            db.session.commit()
            flash(f"Added {created} entr{'y' if created == 1 else 'ies'} to {project.name}.", "success")
            return redirect(url_for("project_detail", project_id=project.id))
        else:
            flash("Nothing to add — type at least one line.", "error")
            return redirect(url_for("log_bulk"))

    return render_template(
        "log_bulk.html",
        projects=all_projects,
        today=date.today().isoformat(),
        preselect_project=preselect_project,
    )


# ---------- JSON bulk sync (export a scope as JSON, edit it anywhere, upload it back) ----------
#
# The uploaded JSON is treated as the full, authoritative state for whatever
# scope it was exported from: entries with a matching "id" are updated,
# entries with no "id" (or an id from outside the scope) are created, and any
# entry that existed in that scope but is missing from the upload is deleted.
# This mirrors editing/adding/removing rows one by one, just done in bulk.

def _parse_scope(raw, user_id):
    """Turn a 'all' / 'company:<id>' / 'project:<id>' string into
    (scope_type, company_id, project_id), verifying ownership."""
    raw = (raw or "all").strip()
    if raw.startswith("company:"):
        try:
            cid = int(raw.split(":", 1)[1])
        except ValueError:
            return "all", None, None
        company = Company.query.filter_by(id=cid, user_id=user_id).first()
        if company:
            return "company", company.id, None
    elif raw.startswith("project:"):
        try:
            pid = int(raw.split(":", 1)[1])
        except ValueError:
            return "all", None, None
        project = (
            Project.query.join(Company)
            .filter(Project.id == pid, Company.user_id == user_id)
            .first()
        )
        if project:
            return "project", project.company_id, project.id
    return "all", None, None


def _entries_scope_query(user_id, scope_type, company_id=None, project_id=None):
    q = LogEntry.query.join(Project).join(Company).filter(Company.user_id == user_id)
    if scope_type == "project" and project_id:
        q = q.filter(Project.id == project_id)
    elif scope_type == "company" and company_id:
        q = q.filter(Company.id == company_id)
    return q


def _entry_to_dict(e, include_project):
    d = {
        "id": e.id,
        "date": e.date.isoformat(),
        "due_date": e.due_date.isoformat() if e.due_date else None,
        "category": e.category,
        "description": e.description,
        "status": e.status,
    }
    if include_project:
        d["project_id"] = e.project_id
        d["project"] = e.project.name
        d["company"] = e.project.company.name
    return d


def _export_payload(user_id, scope, scope_type, company_id, project_id):
    include_project = scope_type != "project"
    entries = (
        _entries_scope_query(user_id, scope_type, company_id, project_id)
        .order_by(Company.name, Project.name, LogEntry.date)
        .all()
    )
    return {
        "scope": scope,
        "entries": [_entry_to_dict(e, include_project) for e in entries],
    }


@app.route("/log/json", methods=["GET", "POST"])
@login_required
def log_json():
    user_id = session["user_id"]
    all_companies = Company.query.filter_by(user_id=user_id).order_by(Company.name).all()
    all_projects = (
        Project.query.join(Company)
        .filter(Company.user_id == user_id)
        .order_by(Company.name, Project.name)
        .all()
    )

    scope = request.values.get("scope", "all")
    scope_type, company_id, project_id = _parse_scope(scope, user_id)
    scope = "all" if scope_type == "all" else (
        f"company:{company_id}" if scope_type == "company" else f"project:{project_id}"
    )
    scope_company = Company.query.get(company_id) if scope_type == "company" else None
    scope_project = Project.query.get(project_id) if scope_type == "project" else None

    if request.method == "POST":
        uploaded = request.files.get("json_file")
        if uploaded and uploaded.filename:
            raw_text = uploaded.read().decode("utf-8", errors="replace")
        else:
            raw_text = request.form.get("json_text", "")

        def _bail(error_msg):
            flash(error_msg, "error")
            return render_template(
                "log_json.html",
                companies=all_companies,
                projects=all_projects,
                scope=scope, scope_type=scope_type,
                company_id=company_id, project_id=project_id,
                scope_company=scope_company, scope_project=scope_project,
                json_text=raw_text,
                entry_count=None,
            )

        try:
            payload = json.loads(raw_text) if raw_text.strip() else None
        except json.JSONDecodeError as e:
            return _bail(f"That isn't valid JSON — {e.msg} (line {e.lineno}, column {e.colno}).")

        if isinstance(payload, dict):
            entries_in = payload.get("entries")
        elif isinstance(payload, list):
            entries_in = payload
        else:
            entries_in = None

        if not isinstance(entries_in, list):
            return _bail('Expected a JSON object with an "entries" list (or a plain JSON list of entries).')

        existing_by_id = {
            e.id: e for e in _entries_scope_query(user_id, scope_type, company_id, project_id).all()
        }
        seen_ids = set()

        category_set = set(CATEGORIES)
        status_set = set(STATUSES)
        project_by_id = {p.id: p for p in all_projects}
        project_by_name = {(p.company.name.strip().lower(), p.name.strip().lower()): p for p in all_projects}
        company_by_name = {c.name.strip().lower(): c for c in all_companies}

        created = updated = 0
        companies_created = 0
        projects_created = 0
        errors = []

        for i, item in enumerate(entries_in, start=1):
            if not isinstance(item, dict):
                errors.append(f"Item {i}: not a JSON object — skipped.")
                continue

            # Resolve the project this entry belongs to.
            if scope_type == "project":
                proj = scope_project
            else:
                proj = None
                pid = item.get("project_id")
                if pid is not None:
                    try:
                        proj = project_by_id.get(int(pid))
                    except (TypeError, ValueError):
                        proj = None
                if proj is None:
                    key = ((item.get("company") or "").strip().lower(), (item.get("project") or "").strip().lower())
                    proj = project_by_name.get(key)
                if scope_type == "company" and proj and proj.company_id != company_id:
                    proj = None

                # Auto-create the company/project if they don't exist yet.
                # Only applies outside project scope, since project scope is
                # pinned to a single existing project by the URL/dropdown.
                if proj is None:
                    project_name = (item.get("project") or "").strip()
                    if scope_type == "company":
                        # Company is fixed by the scope; only the project may need creating.
                        target_company = scope_company
                    else:
                        company_name = (item.get("company") or "").strip()
                        target_company = None
                        if company_name:
                            target_company = company_by_name.get(company_name.lower())
                            if target_company is None:
                                target_company = Company(
                                    name=company_name, type=COMPANY_TYPES[0], user_id=user_id,
                                )
                                db.session.add(target_company)
                                db.session.flush()  # assign target_company.id
                                company_by_name[company_name.lower()] = target_company
                                all_companies.append(target_company)
                                companies_created += 1

                    if target_company is not None and project_name:
                        proj = Project(
                            name=project_name, type=PROJECT_TYPES[0], company_id=target_company.id,
                        )
                        db.session.add(proj)
                        db.session.flush()  # assign proj.id
                        project_by_id[proj.id] = proj
                        project_by_name[(target_company.name.strip().lower(), project_name.strip().lower())] = proj
                        all_projects.append(proj)
                        projects_created += 1

            if proj is None:
                errors.append(f"Item {i}: couldn't resolve a project for it (check project_id / company+project) — skipped.")
                continue

            date_raw = item.get("date")
            try:
                entry_date = datetime.strptime(date_raw, "%Y-%m-%d").date()
            except (TypeError, ValueError):
                errors.append(f"Item {i}: missing or invalid \"date\" (expected YYYY-MM-DD) — skipped.")
                continue

            due_date = None
            due_raw = item.get("due_date")
            if due_raw:
                try:
                    due_date = datetime.strptime(due_raw, "%Y-%m-%d").date()
                except ValueError:
                    errors.append(f"Item {i}: invalid \"due_date\" — ignored, left blank.")

            description = (item.get("description") or "").strip()
            if not description:
                errors.append(f"Item {i}: missing \"description\" — skipped.")
                continue

            category = item.get("category") or "Other"
            if category not in category_set:
                category = "Other"

            status = item.get("status") or "Pending"
            if status not in status_set:
                status = "Pending"

            entry_id = item.get("id")
            entry = None
            if entry_id is not None:
                try:
                    entry = existing_by_id.get(int(entry_id))
                except (TypeError, ValueError):
                    entry = None

            if entry is not None:
                entry.project_id = proj.id
                entry.date = entry_date
                entry.due_date = due_date
                entry.category = category
                entry.description = description
                entry.status = status
                seen_ids.add(entry.id)
                updated += 1
            else:
                db.session.add(LogEntry(
                    project_id=proj.id, date=entry_date, due_date=due_date,
                    category=category, description=description, status=status,
                ))
                created += 1

        deleted = 0
        for eid, entry in existing_by_id.items():
            if eid not in seen_ids:
                db.session.delete(entry)
                deleted += 1

        db.session.commit()

        summary = ", ".join(
            part for part in [
                f"{companies_created} compan{'y' if companies_created == 1 else 'ies'} created" if companies_created else "",
                f"{projects_created} project{'s' if projects_created != 1 else ''} created" if projects_created else "",
                f"{created} added" if created else "",
                f"{updated} updated" if updated else "",
                f"{deleted} removed" if deleted else "",
            ] if part
        )
        flash(f"Sync complete — {summary}." if summary else "Nothing changed.", "success")
        for err in errors[:10]:
            flash(err, "error")

        return redirect(url_for("log_json", scope=scope))

    export = _export_payload(user_id, scope, scope_type, company_id, project_id)
    return render_template(
        "log_json.html",
        companies=all_companies,
        projects=all_projects,
        scope=scope, scope_type=scope_type,
        company_id=company_id, project_id=project_id,
        scope_company=scope_company, scope_project=scope_project,
        json_text=json.dumps(export, indent=2),
        entry_count=len(export["entries"]),
    )


@app.route("/log/json/download")
@login_required
def log_json_download():
    user_id = session["user_id"]
    scope = request.args.get("scope", "all")
    scope_type, company_id, project_id = _parse_scope(scope, user_id)

    export = _export_payload(user_id, scope, scope_type, company_id, project_id)

    scope_label = "all"
    if scope_type == "company":
        company = Company.query.get(company_id)
        scope_label = _safe_filename(company.name) if company else "company"
    elif scope_type == "project":
        project = Project.query.get(project_id)
        scope_label = _safe_filename(project.name) if project else "project"

    json_bytes = json.dumps(export, indent=2).encode("utf-8")
    filename = f"worklog-{scope_label}-{date.today().isoformat()}.json"

    # Same fileno pitfall as the PDF export above — use a plain Response
    # instead of send_file() so no file-like object is handed to the
    # server's wsgi.file_wrapper.
    response = Response(json_bytes, mimetype="application/json")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Content-Length"] = str(len(json_bytes))
    return response


@app.route("/log/<int:entry_id>/edit", methods=["GET", "POST"])
@login_required
def edit_log(entry_id):
    entry = LogEntry.query.get_or_404(entry_id)
    if entry.project.company.user_id != session["user_id"]:
        return redirect(url_for("dashboard"))

    user_id = session["user_id"]
    all_projects = (
        Project.query.join(Company)
        .filter(Company.user_id == user_id)
        .order_by(Company.name, Project.name)
        .all()
    )

    if request.method == "POST":
        project_id = request.form.get("project_id")
        entry_date = request.form.get("date")
        due_date_raw = request.form.get("due_date", "").strip()
        category = request.form.get("category", entry.category)
        description = request.form.get("description", "").strip()
        status = request.form.get("status", entry.status)

        project = Project.query.get(project_id) if project_id else None

        if project and project.company.user_id == user_id and entry_date and description:
            entry.project_id = project.id
            entry.date = datetime.strptime(entry_date, "%Y-%m-%d").date()
            entry.due_date = datetime.strptime(due_date_raw, "%Y-%m-%d").date() if due_date_raw else None
            entry.category = category
            entry.description = description
            entry.status = status
            db.session.commit()
            flash("Entry updated.", "success")
            return redirect(request.form.get("next") or url_for("dashboard"))

        flash("Project, date and description are all required.", "error")

    return render_template(
        "log_edit.html",
        entry=entry,
        projects=all_projects,
        next_url=request.referrer or url_for("dashboard"),
    )


@app.route("/log/<int:entry_id>/delete", methods=["POST"])
@login_required
def delete_log(entry_id):
    entry = LogEntry.query.get_or_404(entry_id)
    if entry.project.company.user_id == session["user_id"]:
        db.session.delete(entry)
        db.session.commit()
        flash("Entry removed.", "success")
    return redirect(request.referrer or url_for("dashboard"))


# ---------- Monthly report ----------

def _safe_filename(name):
    keep = "-_. "
    cleaned = "".join(c if c.isalnum() or c in keep else "" for c in name)
    return cleaned.replace(" ", "-").replace("--", "-")


# Column definitions for the PDF export, in default left-to-right order.
# width is the "weight" used to size the column when all columns are shown;
# widths for a subset are scaled up proportionally to still fill the page.
REPORT_COLUMNS = {
    "date": {"label": "Date", "width": 20, "value": lambda e: e.date.strftime("%Y-%m-%d")},
    "due": {"label": "Due", "width": 20, "value": lambda e: e.due_date.strftime("%Y-%m-%d") if e.due_date else "—"},
    "category": {"label": "Category", "width": 28, "value": lambda e: e.category},
    "description": {"label": "Description", "width": 79, "value": lambda e: e.description},
    "status": {"label": "Status", "width": 25, "value": lambda e: e.status},
}
REPORT_COLUMN_ORDER = ["date", "due", "category", "description", "status"]


def _resolve_export_columns(param):
    """Turn the `columns` query param into an ordered list of valid column
    keys. Falls back to all columns if the param is missing or empty (so
    old bookmarked/shared export links keep working as before)."""
    if not param:
        return list(REPORT_COLUMN_ORDER)
    requested = {c.strip() for c in param.split(",") if c.strip()}
    selected = [c for c in REPORT_COLUMN_ORDER if c in requested]
    return selected or list(REPORT_COLUMN_ORDER)


def _export_column_widths(selected):
    total_weight = sum(REPORT_COLUMNS[c]["width"] for c in selected)
    full_width = sum(col["width"] for col in REPORT_COLUMNS.values())
    return [REPORT_COLUMNS[c]["width"] * full_width / total_weight for c in selected]


def _grouped_entries_for(user_id, year=None, mon=None, company_id=None):
    query = (
        LogEntry.query.join(Project)
        .join(Company)
        .filter(Company.user_id == user_id)
    )
    if year is not None and mon is not None:
        query = query.filter(
            extract("year", LogEntry.date) == year,
            extract("month", LogEntry.date) == mon,
        )
    if company_id:
        query = query.filter(Company.id == company_id)

    entries = query.order_by(Company.name, Project.name, LogEntry.date).all()

    grouped = {}
    status_totals = {s: 0 for s in STATUSES}
    for e in entries:
        company_name = e.project.company.name
        project_name = e.project.name
        grouped.setdefault(company_name, {}).setdefault(project_name, []).append(e)
        status_totals[e.status] = status_totals.get(e.status, 0) + 1

    return entries, grouped, status_totals


@app.route("/report")
@login_required
def report():
    user_id = session["user_id"]
    month_param = request.args.get("month")
    company_id = request.args.get("company_id", type=int)
    if company_id is None:
        active_company = get_active_company()
        if active_company and "company_id" not in request.args:
            company_id = active_company.id

    today = date.today()
    if month_param:
        try:
            year, mon = map(int, month_param.split("-"))
        except ValueError:
            year, mon = today.year, today.month
    else:
        year, mon = today.year, today.month

    month_value = f"{year:04d}-{mon:02d}"

    entries, grouped, status_totals = _grouped_entries_for(user_id, year, mon, company_id)
    month_label = f"{calendar.month_name[mon]} {year}"

    all_companies = Company.query.filter_by(user_id=user_id).order_by(Company.name).all()
    selected_company = Company.query.get(company_id) if company_id else None

    return render_template(
        "report.html",
        grouped=grouped,
        month_value=month_value,
        month_label=month_label,
        total=len(entries),
        status_totals=status_totals,
        companies=all_companies,
        selected_company_id=company_id,
        selected_company=selected_company,
    )


@app.route("/report/export")
@login_required
def report_export():
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, PageBreak,
    )

    user_id = session["user_id"]
    scope = request.args.get("scope", "month")
    month_param = request.args.get("month")
    company_id = request.args.get("company_id", type=int)

    selected_company = Company.query.filter_by(id=company_id, user_id=user_id).first() if company_id else None
    company_suffix = f"-{selected_company.name}" if selected_company else ""
    company_label = f" — {selected_company.name}" if selected_company else ""

    today = date.today()
    if month_param:
        try:
            year, mon = map(int, month_param.split("-"))
        except ValueError:
            year, mon = today.year, today.month
    else:
        year, mon = today.year, today.month

    if scope == "all":
        entries, grouped, status_totals = _grouped_entries_for(user_id, company_id=company_id)
        period_label = f"All logged work{company_label}"
        filename = _safe_filename(f"worklog-full-export{company_suffix}-{today.isoformat()}.pdf")
    else:
        entries, grouped, status_totals = _grouped_entries_for(user_id, year, mon, company_id=company_id)
        period_label = f"{calendar.month_name[mon]} {year}{company_label}"
        filename = _safe_filename(f"worklog-report{company_suffix}-{year:04d}-{mon:02d}.pdf")

    selected_columns = _resolve_export_columns(request.args.get("columns"))
    col_widths_mm = _export_column_widths(selected_columns)

    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer, pagesize=A4,
        topMargin=18 * mm, bottomMargin=18 * mm,
        leftMargin=16 * mm, rightMargin=16 * mm,
        title=f"Worklog Report — {period_label}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TitleStyle", parent=styles["Title"], fontSize=18, textColor=colors.HexColor("#1e2130"),
    )
    sub_style = ParagraphStyle(
        "SubStyle", parent=styles["Normal"], fontSize=10, textColor=colors.HexColor("#6b7280"),
        spaceAfter=14,
    )
    company_style = ParagraphStyle(
        "CompanyStyle", parent=styles["Heading2"], fontSize=13,
        textColor=colors.white, backColor=colors.HexColor("#4f46e5"),
        borderPadding=(6, 8, 6, 8), spaceBefore=14, spaceAfter=8,
    )
    project_style = ParagraphStyle(
        "ProjectStyle", parent=styles["Heading3"], fontSize=10.5,
        textColor=colors.HexColor("#1e2130"), spaceBefore=8, spaceAfter=4,
        fontName="Helvetica-Bold",
    )
    cell_style = ParagraphStyle(
        "CellStyle", parent=styles["Normal"], fontSize=9, leading=12,
    )

    story = []
    story.append(Paragraph("Work Log Report", title_style))
    user_name = session.get("user_name", "")
    story.append(Paragraph(
        f"{user_name} &nbsp;·&nbsp; {period_label} &nbsp;·&nbsp; Generated {today.strftime('%d %B %Y')} "
        f"&nbsp;·&nbsp; {len(entries)} entries",
        sub_style,
    ))

    status_line = "  ·  ".join(
        f"{status}: {count}" for status, count in status_totals.items() if count > 0
    )
    if status_line:
        story.append(Paragraph(status_line, sub_style))

    if not grouped:
        story.append(Paragraph("Nothing logged for this period.", styles["Normal"]))

    for company_name, projects_dict in grouped.items():
        story.append(Paragraph(company_name, company_style))
        for project_name, proj_entries in projects_dict.items():
            story.append(Paragraph(
                f"{project_name} &nbsp;·&nbsp; {len(proj_entries)} item(s)", project_style,
            ))

            table_data = [[Paragraph(REPORT_COLUMNS[c]["label"], cell_style) for c in selected_columns]]
            for e in proj_entries:
                table_data.append([
                    Paragraph(str(REPORT_COLUMNS[c]["value"](e)), cell_style) for c in selected_columns
                ])

            table = Table(table_data, colWidths=[w * mm for w in col_widths_mm], repeatRows=1)
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f4f5f7")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#1e2130")),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#e2e8f0")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fafafa")]),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(table)
            story.append(Spacer(1, 8))

    doc.build(story)
    pdf_bytes = buffer.getvalue()
    buffer.close()

    # NOTE: we intentionally avoid send_file() here. send_file() hands the
    # file-like object to Werkzeug's wrap_file(), which under some WSGI
    # servers (e.g. Passenger/mod_wsgi on cPanel) tries to use the server's
    # wsgi.file_wrapper / sendfile optimization by calling buffer.fileno().
    # A BytesIO has no real file descriptor, so that raises
    # "io.UnsupportedOperation: fileno". The Flask dev server doesn't take
    # that code path, which is why this only breaks once deployed.
    # Returning a plain Response with the raw bytes sidesteps file_wrapper
    # entirely.
    response = Response(pdf_bytes, mimetype="application/pdf")
    response.headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    response.headers["Content-Length"] = str(len(pdf_bytes))
    return response


if __name__ == "__main__":
    app.run(debug=True)