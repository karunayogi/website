import joblib
import numpy as np

def load_model():
    """
    Load the pre-trained Local Outlier Factor model.
    """
    return joblib.load("ai_models/lof_model.pkl")

def predict_anomalies(model, features):
    """
    Predict anomalies and scores using the LOF model.
    Returns:
        - predictions: -1 for anomaly, 1 for normal
        - scores: anomaly scores (lower = more abnormal)
    """
    predictions = model.predict(features)
    scores = model.decision_function(features)
    return predictions, scores

def detect_anomaly(filepath):
    """
    For basic single-file detection.
    Returns True if anomaly is detected.
    """
    from app.feature_extraction import extract_features
    model = load_model()
    features = extract_features(filepath)

    if len(features.shape) == 1:
        features = features.reshape(1, -1)

    prediction = model.predict(features)
    return prediction[0] == -1
