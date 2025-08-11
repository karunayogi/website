import pandas as pd
import numpy as np
from sklearn.neighbors import LocalOutlierFactor
import joblib
import os

# Path to save model
model_path = 'ai_models/lof_model.pkl'

# Dummy training data: simulate normal behavior logs
def generate_training_data():
    np.random.seed(42)
    # Example features: cpu_usage, memory_usage, thread_count, network_activity
    normal_data = np.random.normal(loc=50, scale=10, size=(100, 4))
    return normal_data

def train_lof_model():
    data = generate_training_data()

    lof = LocalOutlierFactor(n_neighbors=20, novelty=True)
    lof.fit(data)

    joblib.dump(lof, model_path)
    print(f"LOF model saved to {model_path}")

if __name__ == '__main__':
    train_lof_model()
