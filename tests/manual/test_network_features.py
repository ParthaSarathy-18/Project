"""Test network model with real CICIDS2017 data to verify feature extraction."""

import pandas as pd
import joblib
from pathlib import Path
import sys

# Add parent directory to path
sys.path.insert(0, str(Path(__file__).parent))

from app.network.network_model import NetworkRiskModel
from app.network.packet_capture import extract_flow_features, FlowData


def test_feature_extraction():
    """Test that extract_flow_features generates the correct features."""
    print("="*70)
    print("TESTING FEATURE EXTRACTION")
    print("="*70)
    
    # Load expected feature names from model
    feature_cols_path = Path("models/network_feature_columns.pkl")
    if not feature_cols_path.exists():
        print("❌ Feature columns file not found")
        return False
    
    expected_features = joblib.load(feature_cols_path)
    print(f"\nExpected {len(expected_features)} features from model:")
    for i, feat in enumerate(expected_features[:10], 1):
        print(f"  {i}. {feat}")
    print(f"  ... ({len(expected_features) - 10} more)")
    
    # Create a dummy flow
    print("\nCreating test flow...")
    flow = FlowData()
    flow.src_port = 12345
    flow.dst_port = 80
    flow.start_time = 1000.0
    flow.last_time = 1010.0
    
    # Add some dummy packets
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
    
    # Extract features
    print("Extracting features from test flow...")
    extracted_features = extract_flow_features(flow)
    
    print(f"\nExtracted {len(extracted_features)} features:")
    for i, feat in enumerate(list(extracted_features.keys())[:10], 1):
        print(f"  {i}. {feat} = {extracted_features[feat]}")
    print(f"  ... ({len(extracted_features) - 10} more)")
    
    # Compare
    print("\n" + "="*70)
    print("FEATURE COMPARISON")
    print("="*70)
    
    extracted_set = set(extracted_features.keys())
    expected_set = set(expected_features)
    
    missing_features = expected_set - extracted_set
    extra_features = extracted_set - expected_set
    
    if missing_features:
        print(f"\n❌ MISSING {len(missing_features)} features in extraction:")
        for feat in sorted(missing_features)[:10]:
            print(f"    - {feat}")
        if len(missing_features) > 10:
            print(f"    ... and {len(missing_features) - 10} more")
    
    if extra_features:
        print(f"\n⚠️  EXTRA {len(extra_features)} features in extraction:")
        for feat in sorted(extra_features)[:10]:
            print(f"    - {feat}")
        if len(extra_features) > 10:
            print(f"    ... and {len(extra_features) - 10} more")
    
    if not missing_features and not extra_features:
        print("\n✅ Feature sets match perfectly!")
        return True
    
    return False


def test_model_prediction():
    """Test model prediction with extracted features."""
    print("\n" + "="*70)
    print("TESTING MODEL PREDICTION")
    print("="*70)
    
    try:
        # Load model
        print("\nLoading network model...")
        model = NetworkRiskModel()
        print("✅ Model loaded successfully")
        
        # Create a test flow
        print("\nCreating test flow for prediction...")
        flow = FlowData()
        flow.src_port = 12345
        flow.dst_port = 80
        flow.start_time = 1000.0
        flow.last_time = 1010.0
        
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
        
        # Extract features
        flow_features = extract_flow_features(flow)
        
        # Predict using flow-based format
        features_dict = {
            'flows': [flow_features],
            'flow_count': 1
        }
        
        print("Making prediction...")
        risk_score = model.predict_risk(features_dict)
        
        print(f"\n✅ Prediction successful!")
        print(f"   Risk Score: {risk_score:.4f}")
        
        if 0.0 <= risk_score <= 1.0:
            print(f"   ✅ Risk score in valid range [0, 1]")
            return True
        else:
            print(f"   ❌ Risk score out of range: {risk_score}")
            return False
        
    except Exception as e:
        print(f"\n❌ Prediction failed: {e}")
        import traceback
        traceback.print_exc()
        return False


def test_real_data_sample():
    """Test with a real sample from CICIDS dataset."""
    print("\n" + "="*70)
    print("TESTING WITH REAL CICIDS DATA")
    print("="*70)
    
    try:
        # Load a small sample from one CSV
        csv_file = Path("data/network/Friday-WorkingHours-Morning.pcap_ISCX.csv")
        if not csv_file.exists():
            print(f"❌ CSV file not found: {csv_file}")
            return False
        
        print(f"\nLoading sample from {csv_file.name}...")
        df = pd.read_csv(csv_file, nrows=10)
        df.columns = df.columns.str.strip()
        
        print(f"Loaded {len(df)} samples")
        
        # Load model
        model = NetworkRiskModel()
        
        # Test prediction on real samples
        print("\nTesting predictions on real samples...")
        for idx in range(min(5, len(df))):
            row = df.iloc[idx]
            
            # Create feature dict (excluding Label column)
            features_dict = row.drop('Label' if 'Label' in row.index else []).to_dict()
            
            # Wrap in flow format for the model
            test_input = {
                'flows': [features_dict],
                'flow_count': 1
            }
            
            risk_score = model.predict_risk(test_input)
            actual_label = row.get('Label', 'UNKNOWN')
            
            print(f"  Sample {idx + 1}: Risk={risk_score:.4f}, Label={actual_label}")
        
        print("\n✅ Real data predictions successful!")
        return True
        
    except Exception as e:
        print(f"\n❌ Real data test failed: {e}")
        import traceback
        traceback.print_exc()
        return False


def main():
    """Run all tests."""
    print("\n" + "="*70)
    print("NETWORK MODEL FEATURE EXTRACTION VALIDATION")
    print("="*70)
    
    results = []
    
    # Test 1: Feature extraction
    results.append(("Feature Extraction", test_feature_extraction()))
    
    # Test 2: Model prediction
    results.append(("Model Prediction", test_model_prediction()))
    
    # Test 3: Real data
    results.append(("Real Data Test", test_real_data_sample()))
    
    # Summary
    print("\n" + "="*70)
    print("TEST SUMMARY")
    print("="*70)
    
    for test_name, passed in results:
        status = "✅ PASS" if passed else "❌ FAIL"
        print(f"{test_name:.<50} {status}")
    
    total_passed = sum(1 for _, passed in results if passed)
    total_tests = len(results)
    
    print(f"\nTotal: {total_passed}/{total_tests} tests passed")
    
    if total_passed == total_tests:
        print("\n✅ All tests passed! Network model is working correctly.")
        return 0
    else:
        print(f"\n❌ {total_tests - total_passed} test(s) failed. Please review the output above.")
        return 1


if __name__ == "__main__":
    exit(main())
