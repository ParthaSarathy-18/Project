"""SHAP-based explainability for XGBoost model predictions."""

from __future__ import annotations

from typing import Any

import numpy as np
import shap


class SHAPExplainer:
    """Generate feature-level explanations using SHAP values."""

    def __init__(self, model: Any) -> None:
        """Initialize SHAP explainer for a trained model.

        Args:
            model: Trained XGBoost model instance.
        """

        self.model = model
        self._explainer: Any | None = None

    def explain_prediction(
        self,
        features: np.ndarray,
        feature_names: list[str] | None = None,
        top_k: int = 5,
    ) -> dict[str, Any]:
        """Generate SHAP explanation for a single prediction.

        Args:
            features: Input feature vector with shape (1, n_features) or (n_features,).
            feature_names: Optional feature names for labeling output.
            top_k: Number of top features to return, ranked by absolute impact.

        Returns:
            Dictionary containing top features and their SHAP impact values.
        """

        if self._explainer is None:
            self._explainer = self._create_explainer()

        features_2d = np.atleast_2d(features)
        explanation = self._explainer(features_2d)

        shap_values = explanation.values[0]
        base_value = explanation.base_values[0] if hasattr(explanation, "base_values") else 0.0

        if feature_names is None:
            feature_names = [f"feature_{i}" for i in range(len(shap_values))]

        ranked_features = self._rank_features(shap_values, feature_names, top_k)

        return {
            "base_value": float(base_value),
            "top_features": ranked_features,
            "prediction_value": float(base_value + np.sum(shap_values)),
        }

    def _create_explainer(self) -> Any:
        """Create a SHAP TreeExplainer for the loaded model."""

        try:
            return shap.TreeExplainer(self.model)
        except Exception as exc:
            raise ValueError(f"Failed to create SHAP explainer: {exc}") from exc

    @staticmethod
    def _rank_features(
        shap_values: np.ndarray,
        feature_names: list[str],
        top_k: int,
    ) -> list[dict[str, Any]]:
        """Rank features by absolute SHAP value and return top-k.

        Args:
            shap_values: SHAP attribution values for each feature.
            feature_names: Feature name labels.
            top_k: Number of top features to return.

        Returns:
            List of feature dictionaries sorted by absolute impact descending.
        """

        feature_impacts = [
            {
                "feature_name": name,
                "impact_value": float(value),
                "abs_impact": float(abs(value)),
            }
            for name, value in zip(feature_names, shap_values, strict=False)
        ]

        ranked = sorted(feature_impacts, key=lambda x: x["abs_impact"], reverse=True)
        top_features = ranked[:top_k]

        for item in top_features:
            del item["abs_impact"]

        return top_features
