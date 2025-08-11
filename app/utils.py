import os
import time

def save_uploaded_file(uploaded_file):
    """
    Saves uploaded file with a timestamp-based name into dataset/samples.
    Returns the full file path.
    """
    os.makedirs("dataset/samples", exist_ok=True)
    timestamp = str(int(time.time()))
    filename = f"user_{timestamp}_{uploaded_file.filename}"
    save_path = os.path.join("dataset", "samples", filename)
    uploaded_file.save(save_path)
    return save_path


def classify_threat(score):
    """
    Classifies anomaly score into specific threat categories and returns recommendation.
    Works with positive scores from LOF output.
    """
    if score > 1.4:
        return "Insider Threat", "Suspicious insider behavior detected. Investigate internal user activity."
    elif 1.2 < score <= 1.4:
        return "Malware-based", "Potential malware signature found. Run antivirus and isolate the system."
    elif 1.0 < score <= 1.2:
        return "Social Engineering", "Signs of phishing or baiting behavior. Educate users and update spam filters."
    elif 0.9 < score <= 1.0:
        return "Data Threats", "Minor data access pattern deviations. Review data logs and apply access controls."
    elif 0.8 < score <= 0.9:
        return "Network-based", "Unusual network activity. Monitor packets and apply firewall rules."
    elif 0.6 < score <= 0.8:
        return "Cloud Threats", "Cloud activity deviation. Audit access and check cloud configuration."
    else:
        return "Normal", "No suspicious behavior detected."
