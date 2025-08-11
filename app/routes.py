from flask import Blueprint, render_template, request, redirect, url_for, flash, session, make_response
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps
from app.models import User, DetectionResult
from app import db
from datetime import datetime
import os
import numpy as np
from app.utils import save_uploaded_file, classify_threat
from app.anomaly_detector import load_model, predict_anomalies  # ✅ ADD THIS HERE

main = Blueprint('main', __name__)

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user' not in session:
            flash("Please log in to continue.", "warning")
            return redirect(url_for('main.auth'))
        return f(*args, **kwargs)
    return decorated_function

@main.route('/auth', methods=['GET', 'POST'])
def auth():
    if request.method == 'POST':
        action = request.form.get('action')
        username = request.form.get('username')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')
        email = request.form.get('email')

        if not username or not password:
            flash("Username and password are required.", "danger")
            return redirect(url_for('main.auth'))

        if action == 'login':
            user = User.query.filter_by(username=username).first()
            if user and check_password_hash(user.password, password):
                session['user'] = user.username
                session['user_id'] = user.id  # ✅ Store user ID for filtering
                flash("Login successful!", "success")
                return redirect(url_for('main.home'))

            else:
                flash("Invalid username or password.", "danger")
                return redirect(url_for('main.auth'))

        elif action == 'register':
            if User.query.filter_by(username=username).first():
                flash("Username already exists.", "warning")
                return redirect(url_for('main.auth'))

            if not confirm_password or password != confirm_password:
                flash("Passwords do not match.", "danger")
                return redirect(url_for('main.auth'))

            hashed_password = generate_password_hash(password)
            new_user = User(username=username, email=email, password=hashed_password)
            db.session.add(new_user)
            db.session.commit()

            flash("Registration successful! Please log in.", "success")
            return redirect(url_for('main.auth'))

        else:
            flash("Invalid form action.", "danger")
            return redirect(url_for('main.auth'))

    return render_template('auth.html')

@main.route('/')
def landing():
    return render_template('landing.html')

@main.route('/home')
@login_required
def home():
    return render_template('home.html')
   
@main.route('/dashboard')
@login_required
def dashboard():
    user_id = session.get('user_id')
    total_threats = DetectionResult.query.filter_by(user_id=user_id).count()
    insider_threats = DetectionResult.query.filter_by(user_id=user_id, threat_type='Insider').count()
    malware_count = DetectionResult.query.filter_by(user_id=user_id, threat_type='Malware').count()

    insider_percent = (insider_threats / total_threats) * 100 if total_threats else 0
    malware_percent = (malware_count / total_threats) * 100 if total_threats else 0

    time_labels = ["Mon", "Tue", "Wed", "Thu", "Fri"]
    detection_counts = [1, 2, 3, 4, 2]

    return render_template(
        'dashboard.html',
        total_files=total_threats,
        insider_threats=insider_threats,
        malware_threats=malware_count,
        model_accuracy=91.2,
        insider_growth=8.2,
        malware_growth=6.7,
        insider_percent=int(insider_percent),
        malware_percent=int(malware_percent),
        time_labels=time_labels,
        detection_counts=detection_counts
    )

@main.route('/settings', methods=['GET'])
@login_required
def settings():
    user = User.query.get(session['user_id'])
    theme = session.get('theme', 'light')
    return render_template('settings.html', user=user, theme=theme)

@main.route('/update_profile', methods=['POST'])
@login_required
def update_profile():
    user = User.query.get(session['user_id'])
    new_username = request.form.get('username')
    new_email = request.form.get('email')

    if new_username:
        user.username = new_username
    if new_email:
        user.email = new_email

    db.session.commit()
    flash('Profile updated successfully.', 'success')
    return redirect(url_for('main.settings'))

@main.route('/update_password', methods=['POST'])
@login_required
def update_password():
    user = User.query.get(session['user_id'])
    current_password = request.form.get('current_password')
    new_password = request.form.get('new_password')

    if not check_password_hash(user.password, current_password):
        flash('Current password is incorrect.', 'danger')
        return redirect(url_for('main.settings'))

    user.password = generate_password_hash(new_password)
    db.session.commit()
    flash('Password updated successfully.', 'success')
    return redirect(url_for('main.settings'))

@main.route('/delete_account', methods=['POST'])
@login_required
def delete_account():
    user = User.query.get(session['user_id'])
    db.session.delete(user)
    db.session.commit()
    session.clear()
    flash('Account deleted successfully.', 'success')
    return redirect(url_for('main.auth'))

@main.route('/toggle_theme', methods=['POST'])
@login_required
def toggle_theme():
    current_theme = session.get('theme', 'light')
    session['theme'] = 'dark' if current_theme == 'light' else 'light'
    return redirect(url_for('main.settings'))


@main.route('/upload', methods=['GET', 'POST'])
@login_required
def upload():
    from app.anomaly_detector import detect_anomaly
    from app.utils import save_uploaded_file

    if request.method == 'POST':
        uploaded_file = request.files.get('logfile')
        if uploaded_file:
            filepath = save_uploaded_file(uploaded_file)
            is_anomaly = detect_anomaly(filepath)
            return render_template('alerts.html', result=is_anomaly)

    return render_template('upload.html')

@main.route('/ai_detection', methods=['GET', 'POST'])
@login_required
def ai_detection():
    import time
    import pandas as pd
    import PyPDF2
    import shutil
    from app.anomaly_detector import load_model, predict_anomalies
    from app.feature_extraction import extract_features
    from app.utils import save_uploaded_file, classify_threat

    results = []

    if request.method == 'POST':
        uploaded_file = request.files.get('logfile')
        if not uploaded_file or uploaded_file.filename == '':
            flash("Please upload a file.", "danger")
            return redirect(url_for('main.ai_detection'))

        filepath = save_uploaded_file(uploaded_file)
        filename = os.path.basename(filepath)

        sample_path = os.path.join('dataset', 'samples')
        os.makedirs(sample_path, exist_ok=True)
        shutil.copyfile(filepath, os.path.join(sample_path, 'uploaded_log.csv'))

        if filename.endswith('.csv'):
            df = pd.read_csv(filepath)
        elif filename.endswith('.txt'):
            with open(filepath, 'r') as f:
                lines = f.readlines()
            df = pd.DataFrame(lines, columns=["log"])
        elif filename.endswith('.pdf'):
            with open(filepath, 'rb') as f:
                reader = PyPDF2.PdfReader(f)
                text = "\n".join([page.extract_text() for page in reader.pages])
            df = pd.DataFrame(text.splitlines(), columns=["log"])
        else:
            flash("Unsupported file type.", "danger")
            return redirect(url_for('main.ai_detection'))

        try:
            features = extract_features(df)
            if len(features.shape) == 1:
                features = features.reshape(1, -1)

            
            model = load_model()
            predictions, scores = predict_anomalies(model, features)


            for i in range(len(predictions)):
                threat_type, solution = classify_threat(scores[i])
                status = "Threat" if predictions[i] == -1 else "Safe"
                reason = "Suspicious file patterns detected" if status == "Threat" else "No threats detected"
                timestamp = time.strftime("%Y-%m-%d %H:%M:%S")

                entry = DetectionResult(
                    filename=filename,
                    status=status,
                    score=float(scores[i]),
                    threat_type=threat_type,
                    solution=solution,
                    user_id=session['user_id']
                )
                db.session.add(entry)

                results.append({
                    "filename": filename,
                    "status": status,
                    "score": round(scores[i], 4),
                    "threat_type": threat_type,
                    "risk": "High Risk" if status == "Threat" else "Low Risk",
                    "solution": solution,
                    "reason": reason,
                    "timestamp": timestamp
                })

            db.session.commit()
            flash("Threat analysis complete.", "success")
            return render_template("ai_detection.html", results=results)

        except Exception as e:
            return f"<h4>Error during AI detection: {str(e)}</h4>"

    user_id = session.get('user_id')
    files = DetectionResult.query.filter_by(user_id=user_id).order_by(DetectionResult.date_uploaded.desc()).all()
    return render_template("ai_detection.html", history=files)


@main.route('/threat_summary', methods=['GET'])
@login_required
def threat_summary():
    from flask import make_response

    user_id = session.get('user_id')

    detections = (DetectionResult.query
                  .filter_by(user_id=user_id)
                  .order_by(DetectionResult.date_uploaded.asc())
                  .all())

    if not detections:
        flash("No detection history found. Please run AI Detection first.", "warning")
        resp = make_response(render_template("threatsummary.html"))  # <-- fixed
        resp.headers['Cache-Control'] = 'no-store'
        return resp

    high_count = medium_count = low_count = 0
    timeline_data = []

    for i, d in enumerate(detections):
        try:
            score = float(d.score)
        except (TypeError, ValueError):
            score = 0.0

        if score > 1.2:
            risk = "High";   high_count += 1
        elif score >= 0.9:
            risk = "Medium"; medium_count += 1
        else:
            risk = "Low";    low_count += 1

        timeline_data.append({"time": f"Row {i + 1}", "risk": risk})

    time_labels   = [t["time"] for t in timeline_data]
    high_series   = [1 if t["risk"] == "High"   else 0 for t in timeline_data]
    medium_series = [1 if t["risk"] == "Medium" else 0 for t in timeline_data]
    low_series    = [1 if t["risk"] == "Low"    else 0 for t in timeline_data]

    scores = []
    for d in detections:
        try:
            scores.append(float(d.score))
        except (TypeError, ValueError):
            pass
    avg_score = (sum(scores) / len(scores)) if scores else 0.0
    risk_level = "High" if avg_score > 1.2 else ("Medium" if avg_score >= 0.9 else "Low")

    # Most recent example rows per band
    risk_table = []
    rev = list(reversed(detections))

    def fmt_row(level, predicate):
        for d in rev:
            try:
                s = float(d.score)
            except (TypeError, ValueError):
                continue
            if predicate(s):
                return {
                    "level": level,
                    "count": {"High": high_count, "Medium": medium_count, "Low": low_count}[level],
                    "file": d.filename,
                    "date": d.date_uploaded.strftime("%Y-%m-%d")
                }
        return None

    for level, pred in [
        ("High",   lambda s: s > 1.2),
        ("Medium", lambda s: 0.9 <= s <= 1.2),
        ("Low",    lambda s: s < 0.9),
    ]:
        row = fmt_row(level, pred)
        if row: risk_table.append(row)

    context = dict(
        risk_level=risk_level,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        time_labels=time_labels,
        high_series=high_series,
        medium_series=medium_series,
        low_series=low_series,
        risk_table=risk_table,
    )

    resp = make_response(render_template("threat_summary.html", **context))
    resp.headers['Cache-Control'] = 'no-store'
    return resp

@main.route('/report')
@login_required
def report():
    import pandas as pd
    from app.feature_extraction import extract_features
    from app.anomaly_detector import load_model, predict_anomalies

    filepath = os.path.join('dataset', 'samples', 'uploaded_log.csv')
    if not os.path.exists(filepath):
        flash("No uploaded log found. Please upload a system log first.", "warning")
        return render_template('report.html')

    df = pd.read_csv(filepath)
    features_df = extract_features(df)

    if len(features_df.shape) == 1:
        features_df = features_df.reshape(1, -1)

    model = load_model()
    predictions, scores = predict_anomalies(model, features_df)

    anomaly_data = [
        {
            'timestamp': df.get("timestamp", pd.Series([f"Row {i+1}" for i in range(len(df))]))[i],
            'score': round(scores[i], 4)
        }
        for i, pred in enumerate(predictions) if pred == 1
    ]

    avg_score = round(sum(scores) / len(scores), 4)
    risk_level = "High" if avg_score > 1.8 else "Medium" if avg_score > 1.2 else "Low"

    report_data = {
        "risk_level": risk_level,
        "avg_score": avg_score,
        "total_rows": len(df),
        "anomaly_count": len(anomaly_data),
        "anomalies": anomaly_data
    }

    return render_template('report.html', report=report_data)

@main.route('/report/pdf')
@login_required
def report_pdf():
    import pandas as pd
    from app.feature_extraction import extract_features
    from app.anomaly_detector import load_model, predict_anomalies
    from xhtml2pdf import pisa
    from io import BytesIO

    filepath = os.path.join('dataset', 'samples', 'uploaded_log.csv')
    if not os.path.exists(filepath):
        flash("No uploaded log found. Please upload a system log first.", "warning")
        return redirect(url_for('main.report'))

    df = pd.read_csv(filepath)
    features_df = extract_features(df)

    if len(features_df.shape) == 1:
        features_df = features_df.reshape(1, -1)

    model = load_model()
    predictions, scores = predict_anomalies(model, features_df)

    anomaly_data = [
        {
            'timestamp': df.get("timestamp", pd.Series([f"Row {i+1}" for i in range(len(df))]))[i],
            'score': round(scores[i], 4)
        }
        for i, pred in enumerate(predictions) if pred == 1
    ]

    avg_score = round(sum(scores) / len(scores), 4)
    risk_level = "High" if avg_score > 1.8 else "Medium" if avg_score > 1.2 else "Low"

    report_data = {
        "risk_level": risk_level,
        "avg_score": avg_score,
        "total_rows": len(df),
        "anomaly_count": len(anomaly_data),
        "anomalies": anomaly_data
    }

    html = render_template("report_pdf.html", report=report_data)
    pdf_stream = BytesIO()
    pisa.CreatePDF(src=html, dest=pdf_stream)
    pdf_stream.seek(0)

    response = make_response(pdf_stream.read())
    response.headers["Content-Type"] = "application/pdf"
    response.headers["Content-Disposition"] = "attachment; filename=threat_report.pdf"
    return response

@main.route('/delete_result/<int:id>', methods=['GET'])
@login_required
def delete_result(id):
    result = DetectionResult.query.get_or_404(id)
    db.session.delete(result)
    db.session.commit()
    flash("Detection result deleted successfully.", "success")
    return redirect(url_for('main.ai_detection'))

@main.route('/logout')
def logout():
    session.clear()
    flash("Logged out successfully.", "success")
    return redirect(url_for('main.landing'))

