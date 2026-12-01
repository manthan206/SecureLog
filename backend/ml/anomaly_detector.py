
import pandas as pd
from sklearn.ensemble import IsolationForest


def detect_anomalies(events):

    if not events:
        return []

    df = pd.DataFrame(events)

    # Create one feature record per source IP.
    features = df.groupby("source_ip").agg(
        total_requests=("source_ip", "count"),
        unique_endpoints=("endpoint", "nunique"),
        failed_requests=(
            "status_code",
            lambda values: values.isin([401, 403]).sum()
        ),
        not_found_requests=(
            "status_code",
            lambda values: (values == 404).sum()
        ),
        server_errors=(
            "status_code",
            lambda values: values.between(500, 599).sum()
        )
    ).reset_index()

    feature_columns = [
        "total_requests",
        "unique_endpoints",
        "failed_requests",
        "not_found_requests",
        "server_errors"
    ]

    # Isolation Forest needs at least two IP records
    # to compare activity patterns.
    if len(features) < 2:
        return []

    model = IsolationForest(
        contamination=0.15,
        random_state=42
    )

    features["prediction"] = model.fit_predict(
        features[feature_columns]
    )

    features["anomaly_score"] = model.decision_function(
        features[feature_columns]
    )

    anomalies = []

    for _, row in features.iterrows():

        if row["prediction"] == -1:

            anomalies.append({
                "source_ip": row["source_ip"],
                "anomaly_score": round(
                    float(row["anomaly_score"]), 4
                ),
                "features": {
                    "total_requests": int(row["total_requests"]),
                    "unique_endpoints": int(row["unique_endpoints"]),
                    "failed_requests": int(row["failed_requests"]),
                    "not_found_requests": int(row["not_found_requests"]),
                    "server_errors": int(row["server_errors"])
                },
                "description": (
                    "Unusual request activity identified "
                    "by the Isolation Forest model."
                )
            })

    return anomalies
