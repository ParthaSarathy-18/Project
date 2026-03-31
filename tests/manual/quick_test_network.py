"""Quick test for network feature extraction without SHAP imports."""

import joblib
from pathlib import Path
import sys

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent))

from app.network.packet_capture import extract_flow_features, FlowData


def main():
    """Quick feature extraction test."""
    print("="*70)
    print("QUICK NETWORK FEATURE EXTRACTION VALIDATION")
    print("="*70)
    
    # Load expected features from model
    print("\n1. Loading expected feature names from model...")
    feature_cols_path = Path("models/network_feature_columns.pkl")
    
    if not feature_cols_path.exists():
        print(f"❌ Feature file not found: {feature_cols_path}")
        return 1
    
    expected_features = joblib.load(feature_cols_path)
    print(f"   ✅ Loaded {len(expected_features)} expected features")
    
    # Create test flow
    print("\n2. Creating test flow...")
    flow = FlowData()
    flow.src_port = 12345
    flow.dst_port = 80
    flow.start_time = 1000.0
    flow.last_time = 1010.0
    
    # Add dummy packets
    for i in range(5):
        flow.fwd_packets.append({
            'timestamp': 1000.0 + i,
            'length': 100 + i * 10,
            'header_length': 40,
            'flags': {'SYN': 1 if i == 0 else 0, 'ACK': 1, 'PSH': 0, 'FIN': 0, 'RST': 0, 'URG': 0, 'ECE': 0, 'CWR': 0},
        })
    
    for i in range(3):
        flow.bwd_packets.append({
            'timestamp': 1001.0 + i * 2,
            'length': 60 + i * 5,
            'header_length': 40,
            'flags': {'SYN': 0, 'ACK': 1, 'PSH': 0, 'FIN': 0, 'RST': 0, 'URG': 0, 'ECE': 0, 'CWR': 0},
        })
    
    print(f"   ✅ Created flow with {len(flow.fwd_packets)} fwd and {len(flow.bwd_packets)} bwd packets")
    
    # Extract features
    print("\n3. Extracting features...")
    extracted_features = extract_flow_features(flow)
    print(f"   ✅ Extracted {len(extracted_features)} features")
    
    # Compare feature sets
    print("\n4. Comparing feature sets...")
    extracted_set = set(extracted_features.keys())
    expected_set = set(expected_features)
    
    missing_features = expected_set - extracted_set
    extra_features = extracted_set - expected_set
    
    if missing_features:
        print(f"\n   ❌ MISSING {len(missing_features)} features:")
        for feat in sorted(missing_features):
            print(f"      - {feat}")
    
    if extra_features:
        print(f"\n   ⚠️  EXTRA {len(extra_features)} features:")
        for feat in sorted(extra_features):
            print(f"      - {feat}")
    
    if not missing_features and not extra_features:
        print("   ✅ Feature sets match perfectly!")
        
        # Show sample features
        print("\n5. Sample extracted features:")
        for i, (name, value) in enumerate(list(extracted_features.items())[:10]):
            print(f"      {name:.<40} {value:.4f}")
        print(f"      ... and {len(extracted_features) - 10} more features")
        
        print("\n" + "="*70)
        print("✅ VALIDATION SUCCESSFUL!")
        print("="*70)
        return 0
    else:
        print("\n" + "="*70)
        print("❌ VALIDATION FAILED - Feature mismatch detected")
        print("="*70)
        return 1


if __name__ == "__main__":
    exit(main())
