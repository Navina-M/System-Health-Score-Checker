"""
Standalone script to train the ML models.
Run from the project root: python ml/train_model.py
"""

import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent.parent))

from modules.ml_module import train_models, get_model_info

if __name__ == "__main__":
    print("=" * 55)
    print("  Secure Laptop Health Score — ML Training")
    print("=" * 55)

    result = train_models(verbose=True)

    if result["success"]:
        print(f"\n✓ Classifier Accuracy : {result['clf_accuracy']}%")
        print(f"✓ Regressor MAE       : ±{result['reg_mae']} score points")
        info = get_model_info()
        print("\nFeature Importances:")
        imps = sorted(info["feature_importances"].items(), key=lambda x: x[1], reverse=True)
        for feat, val in imps:
            bar = "█" * int(val * 50)
            print(f"  {feat:<30} {val:.4f}  {bar}")
        print("\n✓ Models saved to ml/ directory.")
    else:
        print("✗ Training failed:", result.get("error"))
