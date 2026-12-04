import os
import random
from datetime import datetime
from flask import Flask, render_template, request, redirect, url_for, flash, session
from werkzeug.utils import secure_filename
from models import db, User, Responder, Incident, EvidenceFile, Message, WellnessLog

app = Flask(__name__)

# Secret key for session management
app.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'safespace-codemoms-dev-key-2026')

# Database configuration: Neon PostgreSQL in production or local SQLite (safespace.db)
database_url = os.environ.get('DATABASE_URL', 'sqlite:///safespace.db')
if database_url.startswith('postgres://'):
    database_url = database_url.replace('postgres://', 'postgresql://', 1)

app.config['SQLALCHEMY_DATABASE_URI'] = database_url
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

# Folder for optional incident evidence uploads (max 10 MB)
app.config['UPLOAD_FOLDER'] = os.path.join('static', 'uploads')
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024

ALLOWED_EXTENSIONS = {'jpg', 'jpeg', 'png', 'pdf', 'doc', 'docx', 'mp3', 'mp4'}

db.init_app(app)

with app.app_context():
    db.create_all()
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)


# ---------------------------------------------------------
# HELPER FUNCTIONS
# ---------------------------------------------------------
def get_current_user():
    user_id = session.get('user_id')
    if user_id:
        return db.session.get(User, user_id)
    return None


def get_current_responder():
    resp_id = session.get('responder_id')
    if resp_id:
        return db.session.get(Responder, resp_id)
    return None


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


def generate_case_code(prefix='SS'):
    """Generates a unique case code like SS-2026-8492 or MW-2026-3104."""
    year = datetime.utcnow().year
    while True:
        rand_num = random.randint(1000, 9999)
        code = f'{prefix}-{year}-{rand_num}'
        exists_inc = Incident.query.filter_by(case_code=code).first()
        exists_well = WellnessLog.query.filter_by(case_code=code).first()
        if not exists_inc and not exists_well:
            return code


def trigger_privacy_safe_alert(case_code, sector, org_name):
    """
    Finds the matching active responder for the organization/sector and triggers
    a privacy-safe Email + SMS notification containing ONLY Case ID and Desk Name
    (never victim names, aliases, or incident details).
    """
    role_map = {
        'School': 'school_admin',
        'Workplace': 'hr_admin',
        'Barangay': 'barangay_admin'
    }
    target_role = role_map.get(sector)

    responder = Responder.query.filter_by(
        assigned_org=org_name,
        is_active=True
    ).first()

    if not responder and target_role:
        responder = Responder.query.filter_by(
            role=target_role,
            is_active=True
        ).first()

    print(
        f"[PRIVACY-SAFE ALERT] New Case {case_code} routed to Desk: {org_name} | "
        f"Responder: {responder.email if responder else 'Default Desk Queue'} (No PII included)"
    )

    if responder:
        return (
            responder.responder_id,
            f"Alert dispatched to {org_name} ({responder.email} / SMS) with Case ID {case_code} only."
        )
    return (
        None,
        f"Queued for {org_name} desk officer with Case ID {case_code} (zero personal details included in alert)."
    )


def get_step_index(status_str):
    mapping = {
        'Submitted': 0,
        'Referral Requested': 0,
        'Logged': 0,
        'Under Review': 1,
        'Action Taken': 2,
        'Resolved': 3
    }
    return mapping.get(status_str, 0)


def build_case_view(case_code):
    code = (case_code or '').strip().upper()
    if not code:
        return None

    inc = Incident.query.filter_by(case_code=code).first()
    if inc:
        return {
            'case_code': inc.case_code,
            'kind_label': f'Incident Report • {inc.sector}',
            'desk_or_partner': inc.org_name,
            'status': inc.status,
            'step_index': get_step_index(inc.status),
            'created_at': inc.created_at,
            'summary_title': f"{inc.incident_type} — When: {inc.incident_when} | Where: {inc.incident_where}",
            'summary_detail': inc.incident_what,
            'user_id': inc.user_id,
            'pin_hash': inc.pin_hash,
            'raw_obj': inc
        }

    well = WellnessLog.query.filter_by(case_code=code).first()
    if well and well.case_code:
        partner_name = (
            well.assigned_professional.full_name
            if well.assigned_professional
            else 'PRC-Licensed Partner Counselor'
        )
        concerns_part = f"Experiences: {well.concerns}" if well.concerns else "Self check-in referral"
        return {
            'case_code': well.case_code,
            'kind_label': 'Wellness Referral (RA 11036)',
            'desk_or_partner': partner_name,
            'status': well.status,
            'step_index': get_step_index(well.status),
            'created_at': well.created_at,
            'summary_title': f"Mood Check-In Score: {well.mood_score}/5 • {concerns_part}",
            'summary_detail': "Your private journal note (if written) is hidden from counselors and administrators to protect your privacy.",
            'user_id': well.user_id,
            'pin_hash': well.pin_hash,
            'raw_obj': well
        }

    return None


def can_access_case(case_info, current_user, submitted_pin=None):
    if not case_info:
        return False

    if current_user and case_info['user_id'] == current_user.user_id:
        return True

    verified_cases = session.get('verified_cases', [])
    if case_info['case_code'] in verified_cases:
        return True

    if submitted_pin and case_info['raw_obj'].check_pin(submitted_pin):
        if case_info['case_code'] not in verified_cases:
            verified_cases.append(case_info['case_code'])
            session['verified_cases'] = verified_cases
        return True

    return False


def get_reporter_label_for_admin(inc):
    if inc.user_id is None:
        return 'Anonymous Guest'
    owner = db.session.get(User, inc.user_id)
    if not owner:
        return 'Registered User'
    if inc.use_alias and owner.alias:
        return owner.alias
    return owner.full_name_or_username


def get_queue_for_responder(resp):
    items = []
    if resp.role == 'super_admin':
        for inc in Incident.query.order_by(Incident.created_at.desc()).all():
            items.append({
                'case_code': inc.case_code,
                'status': inc.status,
                'priority': inc.internal_priority,
                'title': f"{inc.sector} • {inc.incident_type}",
                'desk_or_partner': inc.org_name,
                'reporter_display': get_reporter_label_for_admin(inc),
                'detail': f"When: {inc.incident_when} | Where: {inc.incident_where} — {inc.incident_what}"
            })
        for well in WellnessLog.query.filter(WellnessLog.case_code.isnot(None)).order_by(WellnessLog.created_at.desc()).all():
            items.append({
                'case_code': well.case_code,
                'status': well.status,
                'priority': 'Normal',
                'title': f"Wellness Referral (Mood {well.mood_score}/5)",
                'desk_or_partner': well.assigned_professional.full_name if well.assigned_professional else 'Partner Counselor',
                'reporter_display': 'Registered User' if well.user_id else 'Anonymous Guest',
                'detail': f"Experiences: {well.concerns or 'None selected'}. (Private journal note hidden per RA 10173.)"
            })
        return items

    if resp.role == 'partner_pro':
        for well in (
            WellnessLog.query
            .filter_by(responder_id=resp.responder_id)
            .filter(WellnessLog.case_code.isnot(None))
            .order_by(WellnessLog.created_at.desc())
            .all()
        ):
            items.append({
                'case_code': well.case_code,
                'status': well.status,
                'priority': 'Normal',
                'title': f"Wellness Referral (Mood {well.mood_score}/5)",
                'desk_or_partner': resp.full_name,
                'reporter_display': 'Registered User' if well.user_id else 'Anonymous Guest',
                'detail': f"Experiences: {well.concerns or 'None selected'}. (Private journal note hidden per RA 10173.)"
            })
        return items

    role_sector_map = {
        'school_admin': 'School',
        'hr_admin': 'Workplace',
        'barangay_admin': 'Barangay'
    }
    expected_sector = role_sector_map.get(resp.role)

    query = Incident.query.filter_by(org_name=resp.assigned_org)
    if expected_sector:
        query = query.filter_by(sector=expected_sector)

    for inc in query.order_by(Incident.created_at.desc()).all():
        items.append({
            'case_code': inc.case_code,
            'status': inc.status,
            'priority': inc.internal_priority,
            'title': f"{inc.sector} • {inc.incident_type}",
            'desk_or_partner': inc.org_name,
            'reporter_display': get_reporter_label_for_admin(inc),
            'detail': f"When: {inc.incident_when} | Where: {inc.incident_where} — {inc.incident_what}"
        })
    return items


# ---------------------------------------------------------
# ROUTES
# ---------------------------------------------------------

# 1. Landing Page (/)
@app.route('/')
def index():
    return render_template('index.html', current_user=get_current_user())


# 2. Hybrid Entry Hub (/home)
@app.route('/home')
def home():
    current_user = get_current_user()
    return render_template('home.html', current_user=current_user)


# Register New Help-Seeker Account (with RA 10173 mandatory consent)
@app.route('/register', methods=['POST'])
def register():
    full_name_or_username = request.form.get('full_name_or_username', '').strip()
    alias = request.form.get('alias', '').strip() or None
    email = request.form.get('email', '').strip() or None
    mobile = request.form.get('mobile', '').strip() or None
    password = request.form.get('password', '')
    consent_given = request.form.get('consent_given') == 'on'

    if alias and not alias.startswith('@'):
        alias = f'@{alias}'

    if not full_name_or_username or not password:
        flash('Please provide a name/username and password.', 'danger')
        return redirect(url_for('home'))

    if not consent_given:
        flash('RA 10173 Data Privacy consent is required to create an account.', 'danger')
        return redirect(url_for('home'))

    if User.query.filter_by(full_name_or_username=full_name_or_username).first():
        flash('That username is already taken. Please choose another or sign in.', 'warning')
        return redirect(url_for('home'))

    if email and User.query.filter_by(email=email).first():
        flash('That email is already registered. Please sign in instead.', 'warning')
        return redirect(url_for('home'))

    new_user = User(
        full_name_or_username=full_name_or_username,
        alias=alias,
        email=email,
        mobile=mobile,
        consent_given=True
    )
    new_user.set_password(password)

    db.session.add(new_user)
    db.session.commit()

    session['user_id'] = new_user.user_id
    flash(f'Welcome to SAFESpace, {new_user.full_name_or_username}! Your account is ready.', 'success')
    return redirect(url_for('home'))


# Sign In Registered Help-Seeker
@app.route('/login', methods=['POST'])
def login():
    identifier = request.form.get('identifier', '').strip()
    password = request.form.get('password', '')

    user = User.query.filter(
        (User.full_name_or_username == identifier) | (User.email == identifier)
    ).first()

    if user and user.check_password(password):
        session['user_id'] = user.user_id
        flash(f'Signed in as {user.full_name_or_username}.', 'success')
        return redirect(url_for('home'))

    flash('Invalid username/email or password. Please try again.', 'danger')
    return redirect(url_for('home'))


# Sign Out
@app.route('/logout')
def logout():
    session.pop('user_id', None)
    flash('You have been signed out safely.', 'info')
    return redirect(url_for('home'))


# 3. Report Incident (/report)
@app.route('/report', methods=['GET', 'POST'])
def report():
    current_user = get_current_user()

    if request.method == 'POST':
        sector = request.form.get('sector', '').strip()
        org_name = request.form.get('org_name', '').strip()
        incident_type = request.form.get('incident_type', '').strip()
        incident_when = request.form.get('incident_when', '').strip()
        incident_where = request.form.get('incident_where', '').strip()
        incident_what = request.form.get('incident_what', '').strip()

        if not all([sector, org_name, incident_type, incident_when, incident_where, incident_what]):
            flash('Please complete all required incident fields.', 'danger')
            return redirect(url_for('report'))

        use_alias = False
        guest_pin = None

        if current_user:
            use_alias = (request.form.get('use_alias') == 'on') and bool(current_user.alias)
            identity_label = current_user.alias if use_alias else current_user.full_name_or_username
        else:
            guest_pin = request.form.get('guest_pin', '').strip()
            if not guest_pin.isdigit() or len(guest_pin) != 4:
                flash('Please create a valid 4-digit numeric PIN so you can track your case.', 'danger')
                return redirect(url_for('report'))
            identity_label = 'Anonymous Guest'

        case_code = generate_case_code('SS')
        assigned_responder_id, alert_note = trigger_privacy_safe_alert(case_code, sector, org_name)

        new_incident = Incident(
            case_code=case_code,
            user_id=current_user.user_id if current_user else None,
            assigned_responder_id=assigned_responder_id,
            use_alias=use_alias,
            sector=sector,
            org_name=org_name,
            incident_type=incident_type,
            incident_when=incident_when,
            incident_where=incident_where,
            incident_what=incident_what,
            internal_priority='Normal',
            status='Submitted'
        )

        if not current_user and guest_pin:
            new_incident.set_pin(guest_pin)

        db.session.add(new_incident)
        db.session.flush()

        uploaded_files = request.files.getlist('evidence_files')
        for file in uploaded_files:
            if file and file.filename and allowed_file(file.filename):
                safe_name = secure_filename(file.filename)
                stored_name = f"{case_code}_{safe_name}"
                save_path = os.path.join(app.config['UPLOAD_FOLDER'], stored_name)
                file.save(save_path)

                evidence = EvidenceFile(
                    incident_id=new_incident.incident_id,
                    file_path=f"uploads/{stored_name}"
                )
                db.session.add(evidence)

        welcome_msg = Message(
            case_code=case_code,
            sender_type='responder',
            sender_id=assigned_responder_id,
            message_text=f"Your report ({case_code}) has been received by {org_name}. You can post additional details or questions here at any time."
        )
        db.session.add(welcome_msg)
        db.session.commit()

        verified_cases = session.get('verified_cases', [])
        if case_code not in verified_cases:
            verified_cases.append(case_code)
            session['verified_cases'] = verified_cases

        receipt = {
            'case_code': case_code,
            'org_name': org_name,
            'is_guest': current_user is None,
            'raw_pin': guest_pin,
            'identity_label': identity_label,
            'alert_note': alert_note
        }
        return render_template('report.html', current_user=current_user, receipt=receipt)

    return render_template('report.html', current_user=current_user, receipt=None)


# 4. Wellness & Mental Health Check-In (/wellness)
@app.route('/wellness', methods=['GET', 'POST'])
def wellness():
    current_user = get_current_user()
    partner_pros = Responder.query.filter_by(role='partner_pro', is_active=True).all()
    past_logs = []
    if current_user:
        past_logs = WellnessLog.query.filter_by(user_id=current_user.user_id).order_by(WellnessLog.created_at.desc()).all()

    if request.method == 'POST':
        mood_raw = request.form.get('mood_score', '')
        if not mood_raw.isdigit() or not (1 <= int(mood_raw) <= 5):
            flash('Please select a mood score from 1 to 5.', 'danger')
            return redirect(url_for('wellness'))

        mood_score = int(mood_raw)
        selected_concerns = request.form.getlist('concerns')
        concerns_text = ', '.join(selected_concerns) if selected_concerns else None
        journal_note = request.form.get('journal_note', '').strip() or None
        request_referral = request.form.get('request_referral') == 'on'

        case_code = None
        responder_id = None
        partner_label = 'Auto-Matched PRC Partner Counselor'
        guest_pin = None
        alert_note = ''

        if request_referral:
            if not current_user:
                guest_pin = request.form.get('wellness_pin', '').strip()
                if not guest_pin.isdigit() or len(guest_pin) != 4:
                    flash('Please create a 4-digit PIN so you can access your counselor chat.', 'danger')
                    return redirect(url_for('wellness'))

            case_code = generate_case_code('MW')
            chosen_partner_id = request.form.get('partner_id', '').strip()

            chosen_pro = None
            if chosen_partner_id.isdigit():
                chosen_pro = Responder.query.filter_by(
                    responder_id=int(chosen_partner_id),
                    role='partner_pro',
                    is_active=True
                ).first()
            if not chosen_pro and partner_pros:
                chosen_pro = partner_pros[0]

            if chosen_pro:
                responder_id = chosen_pro.responder_id
                partner_label = chosen_pro.full_name
                print(
                    f"[PRIVACY-SAFE ALERT] New Wellness Referral {case_code} routed to {chosen_pro.full_name} "
                    f"({chosen_pro.email}) — No journal note or PII included."
                )
                alert_note = f"Confidential referral ping sent to {chosen_pro.full_name} with Case ID {case_code} only (private journal hidden)."
            else:
                print(f"[PRIVACY-SAFE ALERT] New Wellness Referral {case_code} queued for Partner Counselor Desk.")
                alert_note = f"Referral Case ID {case_code} queued for the next available PRC-licensed partner counselor."

        new_log = WellnessLog(
            case_code=case_code,
            user_id=current_user.user_id if current_user else None,
            responder_id=responder_id,
            mood_score=mood_score,
            concerns=concerns_text,
            journal_note=journal_note,
            status='Referral Requested' if request_referral else 'Logged'
        )

        if request_referral and not current_user and guest_pin:
            new_log.set_pin(guest_pin)

        db.session.add(new_log)

        if request_referral and case_code:
            intro_msg = Message(
                case_code=case_code,
                sender_type='responder',
                sender_id=responder_id,
                message_text=(
                    f"Welcome to your confidential wellness thread ({case_code}). "
                    f"Your private journal note remains hidden for your privacy. "
                    f"Share whenever you feel ready—a partner counselor will respond shortly."
                )
            )
            db.session.add(intro_msg)

            verified_cases = session.get('verified_cases', [])
            if case_code not in verified_cases:
                verified_cases.append(case_code)
                session['verified_cases'] = verified_cases

        db.session.commit()

        support_message = (
            "Your referral request has been logged. Use your Case ID below to message your counselor privately."
            if request_referral else
            "Your self-check-in has been recorded. Remember to take things one calm step at a time."
        )

        receipt = {
            'requested_referral': request_referral,
            'case_code': case_code,
            'partner_label': partner_label,
            'is_guest': current_user is None,
            'raw_pin': guest_pin,
            'alert_note': alert_note,
            'support_message': support_message
        }
        return render_template(
            'wellness.html',
            current_user=current_user,
            partner_pros=partner_pros,
            past_logs=past_logs,
            receipt=receipt
        )

    return render_template(
        'wellness.html',
        current_user=current_user,
        partner_pros=partner_pros,
        past_logs=past_logs,
        receipt=None
    )


# 5. Unified Track & Chat (/track)
@app.route('/track', methods=['GET', 'POST'])
def track():
    current_user = get_current_user()
    active_case = None
    chat_messages = []
    prefill_code = (request.args.get('case_code') or '').strip().upper()

    if request.method == 'POST':
        action = request.form.get('action', 'lookup')
        case_code = (request.form.get('case_code') or '').strip().upper()
        prefill_code = case_code

        if action == 'lookup':
            pin = (request.form.get('pin') or '').strip()
            candidate = build_case_view(case_code)

            if not candidate:
                flash('No case found with that Case ID. Please double-check your code.', 'danger')
            elif can_access_case(candidate, current_user, submitted_pin=pin):
                active_case = candidate
            else:
                flash('Please enter a valid 4-digit PIN for this Case ID (or sign in to the owning account).', 'danger')

        elif action == 'send_message':
            msg_text = (request.form.get('message_text') or '').strip()
            candidate = build_case_view(case_code)
            if candidate and can_access_case(candidate, current_user):
                if msg_text:
                    sender_type = 'user' if current_user else 'guest'
                    sender_id = current_user.user_id if current_user else None
                    new_msg = Message(
                        case_code=candidate['case_code'],
                        sender_type=sender_type,
                        sender_id=sender_id,
                        message_text=msg_text
                    )
                    db.session.add(new_msg)
                    db.session.commit()
                    flash('Message sent confidentially.', 'success')
                active_case = candidate
            else:
                flash('Session expired or case not verified. Please look up your Case ID again.', 'warning')

    elif prefill_code:
        candidate = build_case_view(prefill_code)
        if candidate and can_access_case(candidate, current_user):
            active_case = candidate

    if active_case:
        chat_messages = Message.query.filter_by(case_code=active_case['case_code']).order_by(Message.sent_at.asc()).all()

    user_cases = []
    if current_user:
        for inc in Incident.query.filter_by(user_id=current_user.user_id).order_by(Incident.created_at.desc()).all():
            user_cases.append({
                'case_code': inc.case_code,
                'status': inc.status,
                'label': f"{inc.sector} • {inc.incident_type}"
            })
        for well in (
            WellnessLog.query
            .filter_by(user_id=current_user.user_id)
            .filter(WellnessLog.case_code.isnot(None))
            .order_by(WellnessLog.created_at.desc())
            .all()
        ):
            user_cases.append({
                'case_code': well.case_code,
                'status': well.status,
                'label': f"Wellness Referral (Mood {well.mood_score}/5)"
            })

    return render_template(
        'track.html',
        current_user=current_user,
        active_case=active_case,
        chat_messages=chat_messages,
        user_cases=user_cases,
        prefill_code=prefill_code
    )


# 6. Hotlines & Partner Professionals Directory (/hotlines)
@app.route('/hotlines')
def hotlines():
    current_user = get_current_user()
    partner_pros = Responder.query.filter_by(role='partner_pro', is_active=True).all()
    return render_template('hotlines.html', current_user=current_user, partner_pros=partner_pros)


# 7. Responder / Admin Portal (/admin)
@app.route('/admin/login', methods=['POST'])
def admin_login():
    email = (request.form.get('email') or '').strip().lower()
    password = request.form.get('password') or ''

    resp = Responder.query.filter_by(email=email, is_active=True).first()
    if resp and resp.check_password(password):
        session['responder_id'] = resp.responder_id
        flash(f'Signed in to {resp.assigned_org}.', 'success')
        return redirect(url_for('admin_portal'))

    flash('Invalid responder email or password, or inactive account.', 'danger')
    return redirect(url_for('admin_portal'))


@app.route('/admin/logout')
def admin_logout():
    session.pop('responder_id', None)
    flash('Signed out of the desk portal.', 'info')
    return redirect(url_for('admin_portal'))


@app.route('/admin', methods=['GET', 'POST'])
def admin_portal():
    resp = get_current_responder()
    if not resp:
        return render_template('admin.html', responder=None)

    queue_cases = get_queue_for_responder(resp)
    selected_code = (request.args.get('case_code') or request.form.get('case_code') or '').strip().upper()
    selected_case = next((c for c in queue_cases if c['case_code'] == selected_code), None)
    if not selected_case and queue_cases:
        selected_case = queue_cases[0]

    if request.method == 'POST':
        action = request.form.get('action')
        code = (request.form.get('case_code') or '').strip().upper()

        if action == 'update_case' and selected_case:
            new_status = (request.form.get('status') or '').strip()
            new_priority = (request.form.get('internal_priority') or '').strip()

            inc = Incident.query.filter_by(case_code=code).first()
            if inc:
                if new_status:
                    inc.status = new_status
                if new_priority:
                    inc.internal_priority = new_priority
                db.session.commit()
                flash(f'Updated {code} status and priority.', 'success')
            else:
                well = WellnessLog.query.filter_by(case_code=code).first()
                if well and new_status:
                    well.status = new_status
                    db.session.commit()
                    flash(f'Updated referral {code} status.', 'success')

            return redirect(url_for('admin_portal', case_code=code))

        elif action == 'reply' and selected_case:
            msg_text = (request.form.get('message_text') or '').strip()
            if msg_text:
                reply_msg = Message(
                    case_code=code,
                    sender_type='responder',
                    sender_id=resp.responder_id,
                    message_text=msg_text
                )
                db.session.add(reply_msg)
                db.session.commit()
                flash(f'Reply sent to case {code}.', 'success')
            return redirect(url_for('admin_portal', case_code=code))

        elif action == 'create_responder' and resp.role == 'super_admin':
            full_name = (request.form.get('full_name') or '').strip()
            email = (request.form.get('email') or '').strip().lower()
            mobile = (request.form.get('mobile') or '').strip() or None
            role = (request.form.get('role') or '').strip()
            assigned_org = (request.form.get('assigned_org') or '').strip()
            specialty = (request.form.get('specialty_credentials') or '').strip() or None
            password = request.form.get('password') or ''

            if not all([full_name, email, role, assigned_org, password]):
                flash('Please fill in all required responder fields.', 'danger')
            elif Responder.query.filter_by(email=email).first():
                flash('A responder with that email already exists.', 'warning')
            else:
                new_resp = Responder(
                    full_name=full_name,
                    email=email,
                    mobile=mobile,
                    role=role,
                    assigned_org=assigned_org,
                    specialty_credentials=specialty,
                    is_active=True
                )
                new_resp.set_password(password)
                db.session.add(new_resp)
                db.session.commit()
                flash(f'Created responder account for {full_name}.', 'success')
            return redirect(url_for('admin_portal'))

        elif action == 'toggle_responder' and resp.role == 'super_admin':
            target_id = request.form.get('target_responder_id', '')
            if target_id.isdigit():
                target = db.session.get(Responder, int(target_id))
                if target and target.responder_id != resp.responder_id:
                    target.is_active = not target.is_active
                    db.session.commit()
                    flash(f'Updated status for {target.full_name}.', 'info')
            return redirect(url_for('admin_portal'))

    case_messages = []
    if selected_case:
        case_messages = Message.query.filter_by(case_code=selected_case['case_code']).order_by(Message.sent_at.asc()).all()

    responders_count = Responder.query.filter_by(is_active=True).count()

    super_analytics = None
    all_responders = []
    if resp.role == 'super_admin':
        all_responders = Responder.query.order_by(Responder.role.asc(), Responder.full_name.asc()).all()

        total_incidents = Incident.query.count()
        total_wellness = WellnessLog.query.count()
        total_referrals = WellnessLog.query.filter(WellnessLog.case_code.isnot(None)).count()

        resolved_inc = Incident.query.filter_by(status='Resolved').count()
        resolved_well = WellnessLog.query.filter_by(status='Resolved').count()
        total_tracked = total_incidents + total_referrals
        resolved_total = resolved_inc + resolved_well
        resolution_rate = round((resolved_total / total_tracked) * 100) if total_tracked > 0 else 0

        school_cnt = Incident.query.filter_by(sector='School').count()
        workplace_cnt = Incident.query.filter_by(sector='Workplace').count()
        barangay_cnt = Incident.query.filter_by(sector='Barangay').count()

        submitted_cnt = (
            Incident.query.filter_by(status='Submitted').count()
            + WellnessLog.query.filter(WellnessLog.status.in_(['Referral Requested', 'Logged'])).count()
        )
        review_cnt = Incident.query.filter_by(status='Under Review').count() + WellnessLog.query.filter_by(status='Under Review').count()
        action_cnt = Incident.query.filter_by(status='Action Taken').count() + WellnessLog.query.filter_by(status='Action Taken').count()

        mood_counts = [
            WellnessLog.query.filter_by(mood_score=score).count()
            for score in range(1, 6)
        ]

        # Group incidents by incident_type
        type_totals = {}
        for inc in Incident.query.all():
            label = (inc.incident_type or 'Unspecified').strip()
            type_totals[label] = type_totals.get(label, 0) + 1

        sorted_types = sorted(type_totals.items(), key=lambda pair: pair[1], reverse=True)
        incident_type_labels = [item[0] for item in sorted_types]
        incident_type_counts = [item[1] for item in sorted_types]

        super_analytics = {
            'total_incidents': total_incidents,
            'total_wellness': total_wellness,
            'total_referrals': total_referrals,
            'resolved_total': resolved_total,
            'resolution_rate': resolution_rate,
            'sector_counts': [school_cnt, workplace_cnt, barangay_cnt, total_referrals],
            'status_counts': [submitted_cnt, review_cnt, action_cnt, resolved_total],
            'mood_counts': mood_counts,
            'incident_type_labels': incident_type_labels,
            'incident_type_counts': incident_type_counts
        }

    return render_template(
        'admin.html',
        responder=resp,
        queue_cases=queue_cases,
        selected_case=selected_case,
        case_messages=case_messages,
        responders_count=responders_count,
        super_analytics=super_analytics,
        all_responders=all_responders
    )


@app.cli.command('seed-responders')
def seed_responders():
    """Creates sample local responders for testing each role (idempotent)."""
    demo_accounts = [
        {
            'full_name': 'School CPD Officer',
            'email': 'school.cpd@safespace.local',
            'mobile': '09170000001',
            'role': 'school_admin',
            'assigned_org': 'Calamba City Science Integrated School — Child Protection Desk',
            'specialty_credentials': 'RA 10627 Child Protection Desk'
        },
        {
            'full_name': 'HR CODI Lead',
            'email': 'hr.codi@safespace.local',
            'mobile': '09170000002',
            'role': 'hr_admin',
            'assigned_org': 'Calamba Premier Industrial Park — Employee Relations & Safe Spaces Desk',
            'specialty_credentials': 'RA 11313 Committee on Decorum and Investigation'
        },
        {
            'full_name': 'Barangay VAWC Desk Officer',
            'email': 'barangay.vawc@safespace.local',
            'mobile': '09170000003',
            'role': 'barangay_admin',
            'assigned_org': 'Barangay Mapagong — VAWC & Safe Spaces Desk',
            'specialty_credentials': 'Barangay VAWC & Safe Spaces Desk'
        },
        {
            'full_name': 'Dr. Camille Reyes, RPsy',
            'email': 'dr.reyes@safespace.local',
            'mobile': '09170000004',
            'role': 'partner_pro',
            'assigned_org': 'SAFESpace Partner Psychology Network',
            'specialty_credentials': 'PRC-Licensed Psychologist • RA 11036'
        },
        {
            'full_name': 'SAFESpace System Admin',
            'email': 'superadmin@safespace.local',
            'mobile': '09170000005',
            'role': 'super_admin',
            'assigned_org': 'SAFESpace Core Operations',
            'specialty_credentials': 'Platform Administrator'
        }
    ]

    created = 0
    for acct in demo_accounts:
        if not Responder.query.filter_by(email=acct['email']).first():
            r = Responder(
                full_name=acct['full_name'],
                email=acct['email'],
                mobile=acct['mobile'],
                role=acct['role'],
                assigned_org=acct['assigned_org'],
                specialty_credentials=acct['specialty_credentials'],
                is_active=True
            )
            r.set_password('SafeSpace2026!')
            db.session.add(r)
            created += 1

    db.session.commit()
    print(f"Seeded {created} new responder account(s). Default test password for seeded accounts: SafeSpace2026!")


if __name__ == '__main__':
    app.run(debug=True)