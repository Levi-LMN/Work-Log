import calendar
import io
from datetime import date, datetime
from functools import wraps

from flask import Flask, flash, redirect, render_template, request, session, url_for, send_file
from sqlalchemy import extract

from models import CATEGORIES, COMPANY_TYPES, PROJECT_TYPES, STATUSES, Company, LogEntry, Project, User, db

app = Flask(__name__)
app.secret_key = "worklog-dev-secret-change-me"
app.config["SQLALCHEMY_DATABASE_URI"] = "sqlite:///worklog.db"
app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = False
db.init_app(app)

with app.app_context():
    db.create_all()


def login_required(f):
    @wraps(f)
    def wrapper(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return wrapper


@app.context_processor
def inject_globals():
    return dict(
        current_user_name=session.get("user_name"),
        categories=CATEGORIES,
        statuses=STATUSES,
        company_types=COMPANY_TYPES,
        project_types=PROJECT_TYPES,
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


# ---------- Dashboard ----------

@app.route("/")
@login_required
def dashboard():
    user_id = session["user_id"]

    recent = (
        LogEntry.query.join(Project)
        .join(Company)
        .filter(Company.user_id == user_id)
        .order_by(LogEntry.date.desc(), LogEntry.id.desc())
        .limit(12)
        .all()
    )

    projects = (
        Project.query.join(Company)
        .filter(Company.user_id == user_id)
        .order_by(Company.name, Project.name)
        .all()
    )

    today = date.today()
    month_count = (
        LogEntry.query.join(Project)
        .join(Company)
        .filter(
            Company.user_id == user_id,
            extract("year", LogEntry.date) == today.year,
            extract("month", LogEntry.date) == today.month,
        )
        .count()
    )

    company_count = Company.query.filter_by(user_id=user_id).count()
    project_count = len(projects)

    return render_template(
        "dashboard.html",
        recent=recent,
        projects=projects,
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
        flash(f'Removed "{company.name}" and its projects.', "success")
    return redirect(url_for("companies"))


# ---------- Projects ----------

@app.route("/projects", methods=["GET", "POST"])
@login_required
def projects():
    user_id = session["user_id"]
    all_companies = Company.query.filter_by(user_id=user_id).order_by(Company.name).all()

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

    all_projects = (
        Project.query.join(Company)
        .filter(Company.user_id == user_id)
        .order_by(Company.name, Project.name)
        .all()
    )
    return render_template("projects.html", projects=all_projects, companies=all_companies)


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

    if request.method == "POST":
        project_id = request.form.get("project_id")
        entry_date = request.form.get("date")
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

    if request.method == "POST":
        project_id = request.form.get("project_id")
        entry_date = request.form.get("date")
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
        category = request.form.get("category", entry.category)
        description = request.form.get("description", "").strip()
        status = request.form.get("status", entry.status)

        project = Project.query.get(project_id) if project_id else None

        if project and project.company.user_id == user_id and entry_date and description:
            entry.project_id = project.id
            entry.date = datetime.strptime(entry_date, "%Y-%m-%d").date()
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

            table_data = [[
                Paragraph("Date", cell_style),
                Paragraph("Category", cell_style),
                Paragraph("Description", cell_style),
                Paragraph("Status", cell_style),
            ]]
            for e in proj_entries:
                table_data.append([
                    Paragraph(e.date.strftime("%Y-%m-%d"), cell_style),
                    Paragraph(e.category, cell_style),
                    Paragraph(e.description, cell_style),
                    Paragraph(e.status, cell_style),
                ])

            table = Table(table_data, colWidths=[22 * mm, 30 * mm, 95 * mm, 25 * mm], repeatRows=1)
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
    buffer.seek(0)

    return send_file(
        buffer,
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )


if __name__ == "__main__":
    app.run(debug=True)