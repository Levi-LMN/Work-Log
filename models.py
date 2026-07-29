from datetime import datetime, date
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

db = SQLAlchemy()

COMPANY_TYPES = ["Employer", "Side Hustle"]
PROJECT_TYPES = ["Project", "Maintenance"]
CATEGORIES = ["Change Request", "New Feature", "Bug Fix", "Action Item", "Maintenance Task", "Other"]
STATUSES = ["Pending", "In Progress", "Completed"]


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    companies = db.relationship(
        "Company", backref="owner", cascade="all, delete-orphan", lazy=True
    )

    def set_password(self, raw_password):
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password):
        return check_password_hash(self.password_hash, raw_password)


class Company(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(120), nullable=False)
    type = db.Column(db.String(30), nullable=False, default="Employer")
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False)

    projects = db.relationship(
        "Project", backref="company", cascade="all, delete-orphan", lazy=True
    )


class Project(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(150), nullable=False)
    type = db.Column(db.String(30), nullable=False, default="Project")
    platform = db.Column(db.String(100))
    company_id = db.Column(db.Integer, db.ForeignKey("company.id"), nullable=False)

    entries = db.relationship(
        "LogEntry", backref="project", cascade="all, delete-orphan", lazy=True
    )


class LogEntry(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    date = db.Column(db.Date, nullable=False, default=date.today)
    category = db.Column(db.String(50), nullable=False, default="Action Item")
    description = db.Column(db.Text, nullable=False)
    status = db.Column(db.String(30), nullable=False, default="Completed")
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    project_id = db.Column(db.Integer, db.ForeignKey("project.id"), nullable=False)