# PASTE THIS INTO A NEW CELL AT THE BOTTOM OF YOUR RUNNING JUPYTER NOTEBOOK.
# It must run AFTER your previous group-aware experiment has created:
# safe_model, X_test_safe, and y_test_safe.

from pathlib import Path
import joblib

# Launch Jupyter from your MalwareDetection repository folder.
export_dir = Path.cwd() / "DroidScope_Web_Demo" / "assets"
export_dir.mkdir(parents=True, exist_ok=True)

joblib.dump(safe_model, export_dir / "model.joblib")

# Store the held-out test examples and labels for a classroom demo.
example_records = X_test_safe.reset_index(drop=True).copy()
example_records.insert(
    0,
    "actual_label",
    y_test_safe.reset_index(drop=True).astype(int)
)
example_records.to_csv(export_dir / "demo_samples.csv", index=False)

print("Saved model to:", export_dir / "model.joblib")
print("Saved sample data to:", export_dir / "demo_samples.csv")
print("Test examples:", len(example_records))
print("Feature count:", example_records.shape[1] - 1)
