from datetime import datetime
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import generate_password_hash, check_password_hash

# Initialize the SQLAlchemy database object (connected to Flask inside app.py)
db = SQLAlchemy()


# ---------------------------------------------------------
# 1. USERS TABLE (Registered Help-Seekers)
# ---------------------------------------------------------
class User(db.Model):
    __tablename__ = 'users'

    user_id = db.Column(db.Integer, primary_key=True)
    full_name_or_username = db.Column(db.String(120), nullable=False)
    alias = db.Column(db.String(60), nullable=True)       # e.g., @SilentHope24
    email = db.Column(db.String(120), unique=True, nullable=True)
    mobile = db.Column(db.String(20), nullable=True)
    password_hash = db.Column(db.String(256), nullable=False)
    consent_given = db.Column(db.Boolean, default=False, nullable=False)  # RA 10173 consent
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationships (lets us easily fetch a user's incidents & wellness logs)
    incidents = db.relationship('Incident', backref='reporter', lazy=True)
    wellness_logs = db.relationship('WellnessLog', backref='user', lazy=True)

    def set_password(self, raw_password):
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password):
        return check_password_hash(self.password_hash, raw_password)


# ---------------------------------------------------------
# 2. RESPONDERS TABLE (Admins & PRC-Licensed Professionals)
# ---------------------------------------------------------
class Responder(db.Model):
    __tablename__ = 'responders'

    responder_id = db.Column(db.Integer, primary_key=True)
    full_name = db.Column(db.String(120), nullable=False)
    # Roles: 'school_admin', 'hr_admin', 'barangay_admin', 'partner_pro', 'super_admin'
    role = db.Column(db.String(40), nullable=False)
    assigned_org = db.Column(db.String(150), nullable=True)
    specialty_credentials = db.Column(db.String(200), nullable=True)  # e.g., PRC RPsy #001234
    email = db.Column(db.String(120), unique=True, nullable=False)    # Required for alerts
    mobile = db.Column(db.String(20), nullable=False)                 # Required for SMS alerts
    password_hash = db.Column(db.String(256), nullable=False)
    is_active = db.Column(db.Boolean, default=True, nullable=False)

    # Relationships
    assigned_incidents = db.relationship('Incident', backref='assigned_responder', lazy=True)
    wellness_referrals = db.relationship('WellnessLog', backref='assigned_professional', lazy=True)

    def set_password(self, raw_password):
        self.password_hash = generate_password_hash(raw_password)

    def check_password(self, raw_password):
        return check_password_hash(self.password_hash, raw_password)


# ---------------------------------------------------------
# 3. INCIDENTS TABLE (RA 10627 & RA 11313 Reports)
# ---------------------------------------------------------
class Incident(db.Model):
    __tablename__ = 'incidents'

    incident_id = db.Column(db.Integer, primary_key=True)
    case_code = db.Column(db.String(20), unique=True, nullable=False)  # e.g., SS-2026-8492
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id'), nullable=True)  # Null if Guest
    assigned_responder_id = db.Column(db.Integer, db.ForeignKey('responders.responder_id'), nullable=True)
    pin_hash = db.Column(db.String(256), nullable=True)  # 4-digit PIN hash for Guests
    use_alias = db.Column(db.Boolean, default=False, nullable=False)

    sector = db.Column(db.String(50), nullable=False)           # School, Workplace, Barangay
    org_name = db.Column(db.String(150), nullable=False)        # Partner organization
    incident_type = db.Column(db.String(100), nullable=False)   # Bullying, Catcalling, Cyberharassment, etc.
    incident_when = db.Column(db.String(120), nullable=False)
    incident_where = db.Column(db.String(150), nullable=False)
    incident_what = db.Column(db.Text, nullable=False)

    # Set by Admin only (Low, Normal, High, Urgent)
    internal_priority = db.Column(db.String(20), default='Normal', nullable=False)
    # Status: Submitted, Under Review, Action Taken, Resolved
    status = db.Column(db.String(30), default='Submitted', nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    # Relationship to uploaded evidence files
    evidence_files = db.relationship('EvidenceFile', backref='incident', lazy=True, cascade='all, delete-orphan')

    def set_pin(self, raw_pin):
        self.pin_hash = generate_password_hash(str(raw_pin))

    def check_pin(self, raw_pin):
        if not self.pin_hash:
            return False
        return check_password_hash(self.pin_hash, str(raw_pin))


# ---------------------------------------------------------
# 4. EVIDENCE FILES TABLE (Optional Attachments)
# ---------------------------------------------------------
class EvidenceFile(db.Model):
    __tablename__ = 'evidence_files'

    file_id = db.Column(db.Integer, primary_key=True)
    incident_id = db.Column(db.Integer, db.ForeignKey('incidents.incident_id'), nullable=False)
    file_path = db.Column(db.String(255), nullable=False)
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)


# ---------------------------------------------------------
# 5. MESSAGES TABLE (Unified Two-Way Confidential Chat)
# ---------------------------------------------------------
class Message(db.Model):
    __tablename__ = 'messages'

    message_id = db.Column(db.Integer, primary_key=True)
    # Links to either Incident.case_code (SS-...) or WellnessLog.case_code (MW-...)
    case_code = db.Column(db.String(20), nullable=False, index=True)
    # 'guest', 'user', or 'responder'
    sender_type = db.Column(db.String(20), nullable=False)
    sender_id = db.Column(db.Integer, nullable=True)  # Null if Guest
    message_text = db.Column(db.Text, nullable=False)
    sent_at = db.Column(db.DateTime, default=datetime.utcnow)


# ---------------------------------------------------------
# 6. WELLNESS LOGS TABLE (RA 11036 Check-Ins & Referrals)
# ---------------------------------------------------------
class WellnessLog(db.Model):
    __tablename__ = 'wellness_logs'

    log_id = db.Column(db.Integer, primary_key=True)
    # Populated only if user requests a partner professional referral (e.g., MW-2026-3104)
    case_code = db.Column(db.String(20), unique=True, nullable=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.user_id'), nullable=True)
    responder_id = db.Column(db.Integer, db.ForeignKey('responders.responder_id'), nullable=True)
    pin_hash = db.Column(db.String(256), nullable=True)

    mood_score = db.Column(db.Integer, nullable=False)          # 1 to 5 scale
    concerns = db.Column(db.Text, nullable=True)                # Selected plain-language checkboxes
    journal_note = db.Column(db.Text, nullable=True)            # Strictly private (never shown to admins)
    status = db.Column(db.String(30), default='Logged', nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def set_pin(self, raw_pin):
        self.pin_hash = generate_password_hash(str(raw_pin))

    def check_pin(self, raw_pin):
        if not self.pin_hash:
            return False
        return check_password_hash(self.pin_hash, str(raw_pin))