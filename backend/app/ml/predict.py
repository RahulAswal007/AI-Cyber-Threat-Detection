
import os
import json
import time
import numpy as np
from app.ml.preprocessing import extract_features


class ModelManager:
    _instance = None

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(ModelManager, cls).__new__(cls)
            cls._instance._load_models()
        return cls._instance

    def _load_models(self):
        model_dir = os.path.join(os.path.dirname(__file__), "models")

        self.metrics = {
            "model_name": "Rule-Based Heuristic Classifier",
            "accuracy": None,
            "precision": None,
            "recall": None,
            "f1_score": None,
            "features": 20,
            "num_classes": 14,
            "trained_at": None
        }

        metrics_path = os.path.join(model_dir, "metrics.json")

        if os.path.exists(metrics_path):
            try:
                with open(metrics_path, "r") as f:
                    self.metrics = json.load(f)
            except (OSError, json.JSONDecodeError):
                pass

        self.is_loaded = True
        self.using_ml_pickle = False

    def _rule_based_inference(self, event: dict, features: np.ndarray) -> tuple:
        dst_port = int(event.get("destination_port", 80))
        bytes_sent = int(event.get("bytes_sent", 0))
        bytes_recv = int(event.get("bytes_received", 0))
        duration = float(event.get("duration_ms", 10.0))
        flags = str(event.get("flags", "")).upper()
        protocol = str(event.get("protocol", "TCP")).upper()
        event_type = str(event.get("event_type", "")).upper()

        if event_type == "DATA_TAMPERING" or (
            "PSH" in flags and
            dst_port in (3306, 5432, 8080) and
            bytes_sent > 2000 and
            bytes_recv < 500
        ):
            return (
                "ANOMALOUS_TRAFFIC",
                0.95,
                "CRITICAL",
                "[Subtype: DATA_TAMPERING] Unauthorized database record modification attempt detected."
            )

        elif event_type == "DATA_DELETION" or (
            dst_port in (3306, 5432) and
            "RST" in flags and
            bytes_sent > 1500
        ):
            return (
                "ANOMALOUS_TRAFFIC",
                0.97,
                "CRITICAL",
                "[Subtype: DATA_DELETION] Destructive database deletion or table-wipe attempt detected."
            )

        elif event_type == "DATA_EXFILTRATION" or (
            bytes_sent > 40000 and bytes_recv < 3000
        ):
            return (
                "DATA_EXFILTRATION",
                0.94,
                "CRITICAL",
                "Outbound data exfiltration pattern detected."
            )

        elif dst_port in (22, 3389) and "SYN" in flags:
            return (
                "BRUTE_FORCE",
                0.94,
                "CRITICAL",
                "Repeated credential-guessing activity pattern detected."
            )

        elif protocol == "UDP" and bytes_sent > 15000:
            return (
                "DDOS",
                0.96,
                "CRITICAL",
                "High-volume asymmetric UDP traffic pattern detected."
            )

        elif (
            (dst_port < 1024 and bytes_sent < 150 and "SYN" in flags)
            or dst_port == 445
        ):
            return (
                "PORT_SCAN",
                0.88,
                "HIGH",
                "Low-byte TCP SYN service-probing pattern detected."
            )

        elif dst_port in (3306, 5432, 1433) or (
            "PSH" in flags and bytes_recv > 1000
        ):
            return (
                "SQL_INJECTION",
                0.91,
                "HIGH",
                "Database-directed traffic requires inspection for possible SQL injection."
            )

        elif dst_port in (8080, 4444, 9001) or (
            "SYN" in flags and "ACK" in flags and bytes_sent < 300
        ):
            return (
                "BOTNET",
                0.85,
                "HIGH",
                "Potential command-and-control beaconing pattern detected."
            )

        elif bytes_sent < 200 and duration < 5.0 and dst_port not in (80, 443):
            return (
                "RECONNAISSANCE",
                0.76,
                "MEDIUM",
                "Possible reconnaissance and service-fingerprinting activity detected."
            )

        elif bytes_sent > 10000 and duration > 500:
            return (
                "DOS",
                0.82,
                "HIGH",
                "Single-source resource-exhaustion traffic pattern detected."
            )

        elif dst_port in (80, 443) and bytes_sent < 5000 and bytes_recv < 20000:
            return (
                "NORMAL",
                0.98,
                "NORMAL",
                "Traffic matches the configured benign HTTP/S heuristic."
            )

        else:
            return (
                "ANOMALOUS_TRAFFIC",
                0.72,
                "MEDIUM",
                "Unusual traffic distribution requires further investigation."
            )

    def predict(self, event: dict) -> dict:
        start_time = time.time()
        features = extract_features(event)

        pred_class, confidence, severity, reason = (
            self._rule_based_inference(event, features)
        )

        risk_score = confidence * 100 if pred_class != "NORMAL" else 0

        prediction_time_ms = round(
            (time.time() - start_time) * 1000, 2
        )

        source_ip = event.get("source_ip", "unknown")
        subtype = None

        if "Subtype: DATA_TAMPERING" in reason:
            subtype = "DATA_TAMPERING"
        elif "Subtype: DATA_DELETION" in reason:
            subtype = "DATA_DELETION"

        recommendations = {
            "DATA_TAMPERING": (
                f"Investigate database modification activity from {source_ip} "
                "and verify database integrity."
            ),
            "DATA_DELETION": (
                f"Investigate destructive database activity from {source_ip} "
                "and verify backup availability."
            ),
            "DATA_EXFILTRATION": (
                f"Investigate unusual outbound traffic from {source_ip} "
                "and review potential data exposure."
            ),
            "BRUTE_FORCE": (
                f"Investigate repeated login attempts from {source_ip} "
                "and enforce multi-factor authentication."
            ),
            "DDOS": (
                f"Investigate high-volume UDP traffic from {source_ip} "
                "and consider rate limiting."
            ),
            "PORT_SCAN": (
                f"Investigate service-probing activity from {source_ip}."
            ),
            "SQL_INJECTION": (
                f"Inspect database-facing requests associated with {source_ip} "
                "and review query parameterization."
            ),
            "BOTNET": (
                f"Investigate possible command-and-control traffic involving {source_ip}."
            ),
            "NORMAL": (
                "No action required. Traffic matches the configured benign heuristic."
            )
        }

        recommended_action = recommendations.get(
            subtype or pred_class,
            f"Investigate suspicious network activity associated with {source_ip}."
        )

        return {
            "threat_type": pred_class,
            "severity": severity,
            "risk_score": round(risk_score, 1),
            "confidence": round(confidence, 4),
            "ml_model": "Rule-Based Heuristic Classifier",
            "prediction_time_ms": prediction_time_ms,
            "features_used": features.tolist()[0],
            "detection_reason": reason,
            "recommended_action": recommended_action
        }

    def get_metrics(self) -> dict:
        return self.metrics


def get_predictor():
    return ModelManager()
