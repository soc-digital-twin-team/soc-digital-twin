
import json
from pathlib import Path

from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix,
    precision_score,
    recall_score,
    f1_score,
)

OUTPUT_DIR = Path("output")

FIXTURES = {
    "benign": 0,
    "port_scan": 1,
    "syn_flood": 1,
}

THRESHOLD = 0.65


def evaluate_model():
    actual = []
    predicted = []

    for name, label in FIXTURES.items():
        file_path = OUTPUT_DIR / f"{name}.jsonl"

        if not file_path.is_file():
            raise FileNotFoundError(
                f"Missing evaluation file: {file_path}"
            )

        with file_path.open("r", encoding="utf-8") as file:
            for line_number, line in enumerate(file, start=1):
                if not line.strip():
                    continue

                try:
                    frame = json.loads(line)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        f"Invalid JSON in {file_path}, "
                        f"line {line_number}"
                    ) from exc

                actual.append(label)
                predicted.append(
                    int(float(frame["anomaly_score"]) >= THRESHOLD)
                )

    if not actual:
        raise ValueError("No telemetry records found.")

    tn, fp, fn, tp = confusion_matrix(
        actual,
        predicted,
        labels=[0, 1],
    ).ravel()

    print("\n========== MODEL EVALUATION ==========")

    print(f"Total samples : {len(actual)}")
    print(f"True Positives: {tp}")
    print(f"True Negatives: {tn}")
    print(f"False Positives: {fp}")
    print(f"False Negatives: {fn}")

    print("\n========== PERFORMANCE METRICS ==========")

    print(f"Accuracy : {accuracy_score(actual, predicted):.4f}")
    print(f"Precision: {precision_score(actual, predicted, zero_division=0):.4f}")
    print(f"Recall   : {recall_score(actual, predicted, zero_division=0):.4f}")
    print(f"F1 Score : {f1_score(actual, predicted, zero_division=0):.4f}")

    print("\n========== CLASSIFICATION REPORT ==========")

    print(
        classification_report(
            actual,
            predicted,
            labels=[0, 1],
            target_names=["Benign", "Attack"],
            zero_division=0,
        )
    )


if __name__ == "__main__":
    evaluate_model()
