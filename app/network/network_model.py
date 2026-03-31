"""Network threat risk inference with optional SHAP explainability support."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import shap

logger = logging.getLogger(__name__)


class NetworkRiskModel:
    """Load and run a trained network risk model with flow-based preprocessing."""

    DEFAULT_PROTOCOL_KEYS = ("TCP", "UDP", "ICMP", "IP", "IPv6", "ARP", "OTHER")

    def __init__(self, model_path: str | Path | None = None) -> None:
        """Initialize model wrapper and load serialized artifacts.

        Args:
            model_path: Optional path to model artifact. If omitted, loads from
                ``models/network_model.pkl`` in the project root.
        """

        self.model_path = Path(model_path) if model_path else self._default_model_path()
        self.model: Any | None = None
        self.scaler: Any | None = None
        self.feature_names: list[str] | None = None
        self._explainer: Any | None = None
        self._load_artifact()

    @staticmethod
    def _default_model_path() -> Path:
        """Return the default location for the serialized network model."""

        return Path(__file__).resolve().parents[2] / "models" / "network_model.pkl"

    def _load_artifact(self) -> None:
        """Load model bundle from disk.

        Supported artifact formats:
        - Model object only
        - Dict with keys: ``model``, optional ``scaler``, optional ``feature_names``
        - Tuple of ``(model, scaler)``
        Also attempts to load network_feature_columns.pkl if available.
        """

        if not self.model_path.exists():
            raise FileNotFoundError(f"Model file not found at: {self.model_path}")

        artifact = joblib.load(self.model_path)

        if isinstance(artifact, dict):
            self.model = artifact.get("model") or artifact.get("estimator")
            self.scaler = artifact.get("scaler")
            names = artifact.get("feature_names")
            self.feature_names = list(names) if names is not None else None
        elif isinstance(artifact, tuple) and len(artifact) >= 2:
            self.model = artifact[0]
            self.scaler = artifact[1]
        else:
            self.model = artifact

        if self.model is None:
            raise ValueError("Loaded artifact does not contain a valid model object.")

        # Try to load feature columns from separate file
        if self.feature_names is None:
            feature_cols_path = self.model_path.parent / "network_feature_columns.pkl"
            if feature_cols_path.exists():
                try:
                    self.feature_names = list(joblib.load(feature_cols_path))
                    import logging
                    logger = logging.getLogger(__name__)
                    logger.info(f"Loaded {len(self.feature_names)} feature names from {feature_cols_path}")
                except Exception as exc:
                    import logging
                    logger = logging.getLogger(__name__)
                    logger.warning(f"Could not load feature columns: {exc}")

    def predict_risk(self, live_features: dict[str, Any]) -> float:
        """Predict a risk score in the range [0, 1] from live network features.

        Args:
            live_features: Runtime feature payload from packet capture.
                Expected format: {'flows': [flow_feature_dict, ...], 'flow_count': int}

        Returns:
            Average risk score across all flows as a float between 0 and 1.
        """
        # Handle flow-based features
        if 'flows' in live_features and isinstance(live_features['flows'], list):
            flows = live_features['flows']
            
            if not flows:
                logger.debug("No active flows detected - returning risk score 0.0")
                return 0.0
            
            # Convert flows to dataframe and predict
            risk_scores = []
            for flow_features in flows:
                try:
                    transformed = self._transform_flow_features(flow_features)
                    score = self._predict_probability(transformed)
                    risk_scores.append(float(np.clip(score, 0.0, 1.0)))
                except Exception as exc:
                    logger.warning(f"Failed to process flow: {exc}")
                    continue
            
            if not risk_scores:
                return 0.0
            
            avg_risk = float(np.mean(risk_scores))
            max_risk = float(np.max(risk_scores))
            
            logger.info(
                f"🔍 Flows analyzed: {len(flows)} | "
                f"Avg Risk: {avg_risk:.4f} | "
                f"Max Risk: {max_risk:.4f}"
            )
            
            return avg_risk
        
        # Legacy support for old simple features
        else:
            transformed, _ = self._transform_features(live_features)
            score = self._predict_probability(transformed)
            return float(np.clip(score, 0.0, 1.0))

    def _transform_flow_features(self, flow_features: dict[str, float]) -> np.ndarray:
        """Convert CICIDS-style flow features into model-ready numeric vector.
        
        Args:
            flow_features: Dictionary of flow features from extract_flow_features().
        
        Returns:
            Scaled feature vector ready for model prediction.
        """
        if not self.feature_names:
            raise ValueError("Model feature names not loaded - cannot process flows")
        
        # Build feature vector in exact order of model's feature_names
        feature_vector = []
        for feature_name in self.feature_names:
            value = flow_features.get(feature_name, 0.0)
            feature_vector.append(float(value))
        
        # Convert to numpy array and reshape
        vector = np.asarray(feature_vector, dtype=float).reshape(1, -1)
        
        # Apply scaling if scaler is available
        if self.scaler is not None:
            vector = self.scaler.transform(vector)
        
        return vector

    def _transform_features(self, live_features: dict[str, Any]) -> tuple[np.ndarray, list[str]]:
        """Convert live feature dictionary into model-ready numeric vector."""

        feature_vector, feature_names = self._build_feature_vector(live_features)
        
        # Validate feature count against expected model input
        expected_count = len(self.feature_names) if self.feature_names else len(feature_vector)
        if len(feature_vector) != expected_count and self.feature_names:
            import logging
            logger = logging.getLogger(__name__)
            logger.warning(
                f"Feature count mismatch: expected {expected_count}, got {len(feature_vector)}. "
                f"Padding with zeros."
            )
            # Pad with zeros to match expected count
            feature_vector = feature_vector + [0.0] * (expected_count - len(feature_vector))
        
        vector = np.asarray(feature_vector, dtype=float).reshape(1, -1)
        if self.scaler is not None:
            vector = self.scaler.transform(vector)
        return vector, feature_names

    def explain_prediction(self, live_features: dict[str, Any]) -> dict[str, Any]:
        """Generate SHAP explanation for a single live feature sample."""
        transformed, feature_names, selected_flow_index, selected_flow_risk = self._prepare_explanation_input(
            live_features
        )

        explainer = self._get_explainer(transformed)
        explanation = explainer(transformed)

        shap_values = np.asarray(explanation.values[0], dtype=float)
        if shap_values.ndim > 1:
            class_index = 1 if shap_values.shape[0] > 1 else 0
            shap_values = shap_values[class_index]

        base_values = np.asarray(getattr(explanation, "base_values", [0.0]), dtype=float).reshape(-1)
        base_value = float(base_values[0]) if base_values.size else 0.0
        risk_score = self._predict_probability(transformed)

        ranked_impacts = sorted(
            (
                {
                    "feature_name": name,
                    "impact_value": float(value),
                    "abs_impact": float(abs(value)),
                }
                for name, value in zip(feature_names, shap_values, strict=False)
            ),
            key=lambda item: item["abs_impact"],
            reverse=True,
        )

        top_features = [self._serialize_impact(item) for item in ranked_impacts[:5]]
        top_positive_features = [
            self._serialize_impact(item)
            for item in ranked_impacts
            if item["impact_value"] > 0
        ][:5]
        top_negative_features = [
            self._serialize_impact(item)
            for item in ranked_impacts
            if item["impact_value"] < 0
        ][:5]

        analyst_reason = self._build_analyst_reason(
            risk_score=float(np.clip(risk_score, 0.0, 1.0)),
            top_positive=top_positive_features,
            top_negative=top_negative_features,
        )

        return {
            "risk_score": float(np.clip(risk_score, 0.0, 1.0)),
            "base_value": base_value,
            "top_features": top_features,
            "top_positive_features": top_positive_features,
            "top_negative_features": top_negative_features,
            "analyst_reason": analyst_reason,
            "summary": {
                "headline": f"Network risk predicted at {float(np.clip(risk_score, 0.0, 1.0)) * 100:.1f}%",
                "analyst_reason": analyst_reason,
            },
            "target_flow_index": selected_flow_index,
            "target_flow_risk": selected_flow_risk,
            "shap_values": {
                name: float(value) for name, value in zip(feature_names, shap_values, strict=False)
            },
        }

    def _prepare_explanation_input(
        self,
        live_features: dict[str, Any],
    ) -> tuple[np.ndarray, list[str], int | None, float | None]:
        """Select the most informative sample for SHAP explanation.

        For flow-based payloads, explain the highest-risk flow.
        For legacy payloads, explain the single transformed feature vector.
        """

        flows = live_features.get("flows")
        if isinstance(flows, list) and flows and self.feature_names:
            best_index = 0
            best_risk = -1.0
            best_vector: np.ndarray | None = None

            for idx, flow in enumerate(flows):
                try:
                    vector = self._transform_flow_features(flow)
                    flow_risk = self._predict_probability(vector)
                    if flow_risk > best_risk:
                        best_risk = flow_risk
                        best_index = idx
                        best_vector = vector
                except Exception as exc:
                    logger.debug(f"Skipping flow {idx} during SHAP prep: {exc}")

            if best_vector is not None:
                feature_names = self.feature_names or [f"feature_{i}" for i in range(best_vector.shape[1])]
                return best_vector, feature_names, best_index, float(np.clip(best_risk, 0.0, 1.0))

        transformed, feature_names = self._transform_features(live_features)
        return transformed, feature_names, None, None

    def _build_feature_vector(self, live_features: dict[str, Any]) -> tuple[list[float], list[str]]:
        """Build numeric feature vector aligned with model feature expectations."""

        protocol_distribution = live_features.get("protocol_distribution", {}) or {}
        normalized_distribution = {str(key).upper(): float(value) for key, value in protocol_distribution.items()}

        if self.feature_names:
            return self._build_vector_from_declared_features(live_features, normalized_distribution)

        default_names = [
            "packet_count",
            "avg_packet_size",
            *[f"protocol_{name}" for name in self.DEFAULT_PROTOCOL_KEYS],
        ]
        default_values = [
            float(live_features.get("packet_count", 0.0)),
            float(live_features.get("avg_packet_size", 0.0)),
            *[float(normalized_distribution.get(name, 0.0)) for name in self.DEFAULT_PROTOCOL_KEYS],
        ]
        return default_values, default_names

    def _build_vector_from_declared_features(
        self,
        live_features: dict[str, Any],
        normalized_distribution: dict[str, float],
    ) -> tuple[list[float], list[str]]:
        """Map input payload to model-provided feature names when available."""

        values: list[float] = []
        names: list[str] = []

        for feature_name in self.feature_names or []:
            names.append(feature_name)

            if feature_name in live_features:
                values.append(float(live_features.get(feature_name, 0.0)))
                continue

            upper_name = feature_name.upper()
            if upper_name.startswith("PROTOCOL_"):
                protocol_key = upper_name.replace("PROTOCOL_", "", 1)
                values.append(float(normalized_distribution.get(protocol_key, 0.0)))
                continue

            if upper_name.startswith("PROTOCOL_DISTRIBUTION_"):
                protocol_key = upper_name.replace("PROTOCOL_DISTRIBUTION_", "", 1)
                values.append(float(normalized_distribution.get(protocol_key, 0.0)))
                continue

            values.append(float(normalized_distribution.get(upper_name, 0.0)))

        return values, names

    def _predict_probability(self, transformed_features: np.ndarray) -> float:
        """Get positive-class probability from the loaded model."""

        if self.model is None:
            raise ValueError("Model is not loaded")

        if hasattr(self.model, "predict_proba"):
            probabilities = self.model.predict_proba(transformed_features)
            return float(probabilities[0, 1]) if probabilities.shape[1] > 1 else float(probabilities[0, 0])

        if hasattr(self.model, "predict"):
            prediction = self.model.predict(transformed_features)
            raw_value = float(prediction[0])
            if 0.0 <= raw_value <= 1.0:
                return raw_value
            return float(1.0 / (1.0 + np.exp(-raw_value)))

        raise ValueError("Model does not expose a supported predict interface.")

    def _get_explainer(self, transformed_features: np.ndarray) -> Any:
        """Build or return cached SHAP explainer instance."""

        if self._explainer is None:
            try:
                self._explainer = shap.TreeExplainer(self.model)
            except Exception:
                self._explainer = shap.Explainer(self.model, transformed_features)
        return self._explainer

    @staticmethod
    def _serialize_impact(impact: dict[str, float | str]) -> dict[str, Any]:
        """Convert raw SHAP impact row to API-friendly payload."""

        value = float(impact["impact_value"])
        return {
            "feature_name": str(impact["feature_name"]),
            "impact_value": value,
            "direction": "increase_risk" if value > 0 else "decrease_risk",
            "abs_impact": float(abs(value)),
        }

    @staticmethod
    def _build_analyst_reason(
        risk_score: float,
        top_positive: list[dict[str, Any]],
        top_negative: list[dict[str, Any]],
    ) -> str:
        """Build concise human-readable explanation for dashboard analysts."""

        level = "high" if risk_score >= 0.7 else "moderate" if risk_score >= 0.4 else "low"

        pos_feature = top_positive[0]["feature_name"] if top_positive else "none"
        neg_feature = top_negative[0]["feature_name"] if top_negative else "none"

        return (
            f"Predicted network risk is {level}. "
            f"Strongest risk-increasing signal: {pos_feature}. "
            f"Strongest risk-reducing signal: {neg_feature}."
        )
