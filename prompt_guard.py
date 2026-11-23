
from pathlib import Path
import joblib

MODEL_PATH = Path(__file__).resolve().parent / "prompt_guard.joblib"
if not MODEL_PATH.exists():
    raise FileNotFoundError(
        f"Prompt Guard model not found: {MODEL_PATH}\n"
        "Run the notebook's final training/save cell first."
    )

_bundle = joblib.load(MODEL_PATH)


def classify_prompt(text):
    """
    Returns:
        malicious: bool
        category: predicted attack category or None
        p_malicious: malicious probability score
        category_probs: category probability scores or None
    """
    if not isinstance(text, str) or not text.strip():
        return {
            "malicious": True,
            "category": "INVALID_OR_EMPTY_INPUT",
            "p_malicious": 1.0,
            "category_probs": None,
        }

    p = float(
        _bundle["binary"].predict_proba([text])[0, 1]
    )

    threshold = float(_bundle["threshold"])
    is_malicious = p >= threshold

    result = {
        "malicious": is_malicious,
        "category": None,
        "p_malicious": round(p, 4),
        "category_probs": None,
    }

    if is_malicious:
        model = _bundle["category"]
        probabilities = model.predict_proba([text])[0]
        classes = model.classes_

        best_index = probabilities.argmax()

        result["category"] = str(classes[best_index])
        result["category_probs"] = {
            str(label): round(float(score), 4)
            for label, score in zip(classes, probabilities)
        }

    return result
