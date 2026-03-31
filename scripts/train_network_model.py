"""Train network intrusion detection model using CICIDS2017 dataset."""

import pandas as pd
import numpy as np
from pathlib import Path
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
import joblib
import warnings

warnings.filterwarnings('ignore')


def load_and_prepare_data():
    """Load all network CSV files and prepare combined dataset."""
    print("Loading network traffic data...")
    
    data_folder = Path("data/network")
    all_files = list(data_folder.glob("*.csv"))
    
    if not all_files:
        raise FileNotFoundError("No CSV files found in data/network folder")
    
    print(f"Found {len(all_files)} CSV files:")
    for f in all_files:
        print(f"  - {f.name}")
    
    dfs = []
    for file in all_files:
        try:
            df = pd.read_csv(file)
            print(f"  Loaded {file.name}: {len(df)} rows")
            dfs.append(df)
        except Exception as e:
            print(f"  Error loading {file.name}: {e}")
            continue
    
    if not dfs:
        raise ValueError("No data loaded successfully")
    
    # Combine all dataframes
    combined_df = pd.concat(dfs, ignore_index=True)
    print(f"\nCombined dataset: {len(combined_df)} rows, {len(combined_df.columns)} columns")
    
    # For faster training, use a stratified sample
    if len(combined_df) > 500000:
        print(f"\nDataset is large ({len(combined_df)} rows). Using stratified sample of 500k rows for faster training...")
        # Ensure Label column exists before sampling
        if 'Label' in combined_df.columns:
            benign_sample = combined_df[combined_df['Label'] == 'BENIGN'].sample(n=min(300000, len(combined_df[combined_df['Label'] == 'BENIGN'])), random_state=42)
            attack_sample = combined_df[combined_df['Label'] != 'BENIGN'].sample(n=min(200000, len(combined_df[combined_df['Label'] != 'BENIGN'])), random_state=42)
            combined_df = pd.concat([benign_sample, attack_sample], ignore_index=True)
            combined_df = combined_df.sample(frac=1, random_state=42).reset_index(drop=True)  # Shuffle
            print(f"Sampled dataset: {len(combined_df)} rows")
    
    return combined_df


def clean_and_prepare_features(df):
    """Clean data and prepare features for training."""
    print("\nCleaning and preparing data...")
    
    # Remove any leading/trailing spaces from column names
    df.columns = df.columns.str.strip()
    
    # Check for Label column
    if 'Label' not in df.columns:
        raise ValueError("Label column not found in dataset")
    
    # Separate features and labels
    X = df.drop('Label', axis=1)
    y = df['Label']
    
    print(f"Features shape: {X.shape}")
    print(f"Labels shape: {y.shape}")
    
    # Get feature column names (these should be 78 features)
    feature_names = list(X.columns)
    print(f"Total features: {len(feature_names)}")
    
    # Convert labels to binary (BENIGN=0, anything else=1)
    y_binary = (y != 'BENIGN').astype(int)
    
    benign_count = (y_binary == 0).sum()
    attack_count = (y_binary == 1).sum()
    print(f"\nClass distribution:")
    print(f"  BENIGN: {benign_count} ({benign_count/len(y_binary)*100:.2f}%)")
    print(f"  ATTACK: {attack_count} ({attack_count/len(y_binary)*100:.2f}%)")
    
    # Handle infinite and missing values
    print("\nHandling infinite and missing values...")
    X = X.replace([np.inf, -np.inf], np.nan)
    
    # Fill NaN with 0 (faster than median)
    X = X.fillna(0)
    
    # Ensure all columns are numeric (faster conversion)
    print("Converting to numeric types...")
    X = X.astype('float32')  # Use float32 for memory efficiency
    
    return X, y_binary, feature_names


def train_model(X, y, feature_names):
    """Train Random Forest classifier."""
    print("\nSplitting data into train/test sets...")
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"Training set: {len(X_train)} samples")
    print(f"Test set: {len(X_test)} samples")
    
    # Scale features
    print("\nScaling features...")
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)
    
    # Train Random Forest
    print("\nTraining Random Forest classifier...")
    print("  - n_estimators: 100")
    print("  - max_depth: 20")
    print("  - min_samples_split: 10")
    print("  - class_weight: balanced")
    
    rf_model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        min_samples_split=10,
        min_samples_leaf=5,
        class_weight='balanced',
        random_state=42,
        n_jobs=-1,
        verbose=1
    )
    
    rf_model.fit(X_train_scaled, y_train)
    
    # Evaluate
    print("\nEvaluating model on test set...")
    y_pred = rf_model.predict(X_test_scaled)
    y_pred_proba = rf_model.predict_proba(X_test_scaled)[:, 1]
    
    accuracy = accuracy_score(y_test, y_pred)
    print(f"\nAccuracy: {accuracy:.4f}")
    
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['BENIGN', 'ATTACK']))
    
    print("\nConfusion Matrix:")
    cm = confusion_matrix(y_test, y_pred)
    print(cm)
    
    return rf_model, scaler, feature_names, {
        'accuracy': accuracy,
        'confusion_matrix': cm.tolist(),
    }


def save_model(model, scaler, feature_names, metrics):
    """Save trained model and artifacts."""
    print("\nSaving model artifacts...")
    
    models_dir = Path("models")
    models_dir.mkdir(exist_ok=True)
    
    # Save model and scaler together
    model_artifact = {
        'model': model,
        'scaler': scaler,
        'feature_names': feature_names,
        'metrics': metrics,
    }
    
    model_path = models_dir / "network_model.pkl"
    joblib.dump(model_artifact, model_path)
    print(f"  ✅ Saved model to: {model_path}")
    
    # Save feature names separately for easy access
    feature_cols_path = models_dir / "network_feature_columns.pkl"
    joblib.dump(feature_names, feature_cols_path)
    print(f"  ✅ Saved feature columns to: {feature_cols_path}")
    
    # Also save scaler separately (for backward compatibility)
    scaler_path = models_dir / "scaler.pkl"
    joblib.dump(scaler, scaler_path)
    print(f"  ✅ Saved scaler to: {scaler_path}")
    
    print("\n✅ Model training complete!")


def main():
    """Main training pipeline."""
    print("="*70)
    print("NETWORK INTRUSION DETECTION MODEL TRAINING")
    print("="*70)
    
    try:
        # Load data
        df = load_and_prepare_data()
        
        # Prepare features
        X, y, feature_names = clean_and_prepare_features(df)
        
        # Train model
        model, scaler, feature_names, metrics = train_model(X, y, feature_names)
        
        # Save model
        save_model(model, scaler, feature_names, metrics)
        
        print("\n" + "="*70)
        print("TRAINING SUCCESSFUL!")
        print("="*70)
        
    except Exception as e:
        print(f"\n❌ Training failed: {e}")
        import traceback
        traceback.print_exc()
        return 1
    
    return 0


if __name__ == "__main__":
    exit(main())
