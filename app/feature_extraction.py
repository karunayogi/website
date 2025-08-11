# app/feature_extraction.py
import numpy as np
import pandas as pd
import math
import re

def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(s)
    ent = 0.0
    for c in freq.values():
        p = c / total
        ent -= p * math.log2(p)
    return ent

def _text_row_features(text: str) -> np.ndarray:
    t = text or ""
    length = len(t)
    digits = sum(c.isdigit() for c in t)
    uppers = sum(c.isupper() for c in t)
    specials = sum((not c.isalnum()) for c in t)
    entropy = _shannon_entropy(t[:500])  # cap for speed
    ip_like = 1 if re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", t) else 0
    url_like = 1 if re.search(r"https?://|\bwww\.", t, re.I) else 0
    email_like = 1 if re.search(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", t) else 0
    numbers = re.findall(r"-?\d+\.?\d*", t)
    num_sum = float(sum(map(float, numbers))) if numbers else 0.0
    num_cnt = float(len(numbers))
    return np.array([
        length, digits, uppers, specials, entropy,
        ip_like, url_like, email_like, num_sum, num_cnt
    ], dtype=float)

def extract_features(df: pd.DataFrame) -> np.ndarray:
    """
    Return a 2D array [n_rows, n_features].
    - If the DataFrame has obvious numeric columns, use them (robust scaling).
    - Else, treat it as text logs in a 'log' column or join columns per row.
    """
    if df is None or len(df) == 0:
        return np.zeros((0, 10), dtype=float)

    # case 1: numeric data
    num_df = df.select_dtypes(include=["number"])
    if not num_df.empty:
        X = num_df.fillna(0).to_numpy(dtype=float)
        # robust scaling
        med = np.median(X, axis=0)
        iqr = np.percentile(X, 75, axis=0) - np.percentile(X, 25, axis=0)
        iqr[iqr == 0] = 1.0
        Xs = (X - med) / iqr
        return Xs

    # case 2: text logs
    if "log" in df.columns:
        texts = df["log"].astype(str).tolist()
    else:
        # join all columns per row into one string
        texts = df.astype(str).agg(" ".join, axis=1).tolist()

    feats = np.vstack([_text_row_features(t) for t in texts])
    # robust scale
    med = np.median(feats, axis=0)
    iqr = np.percentile(feats, 75, axis=0) - np.percentile(feats, 25, axis=0)
    iqr[iqr == 0] = 1.0
    feats = (feats - med) / iqr
    return feats
