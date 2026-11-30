# DroidScope — Android Permission & API Pattern Analysis

DroidScope is a local Streamlit website for demonstrating a machine-learning classifier that predicts whether a record from the TUANDROMD Android dataset is malware or goodware. The interface is intended for classroom research and is **not an antivirus product or an APK scanner**.

## Features

- Browser-based dashboard and evaluation summary
- Predictions for held-out TUANDROMD test examples with their known labels
- Manual feature-pattern input (experimental; these patterns may not represent real apps)
- Active-feature inspection and Random Forest model score
- Five-fold group-aware cross-validation results and limitations

## Project work and reproducibility

The web interface is new. Its model is exported from a Jupyter experiment based on an existing Android malware classification notebook; the additional duplicate-pattern and group-aware evaluation experiments were performed during this TA-2 adaptation. Reproduce model training in the notebook before using the site. A pickled model is not distributed with this starter project.

The baseline notebook that informed the experiment is **danialtavakoli/MalwareDetection** (https://github.com/danialtavakoli/MalwareDetection). This attribution is important; it should not be represented as a separately authored training implementation. The original repository does not visibly include a redistribution license as of this preparation, so do not republish its code as your own without appropriate permission.

Dataset: TUANDROMD (Tezpur University Android Malware Dataset), available from UCI: https://archive.ics.uci.edu/dataset/855/tuandromd+%28tezpur+university+android+malware+dataset%29 and Kaggle: https://www.kaggle.com/datasets/joebeachcapital/tuandromd . Check dataset terms before sharing dataset files.

## Setup (Windows PowerShell)

1. Extract the `DroidScope_Web_Demo` folder **inside** your existing `MalwareDetection` folder, next to `malware_detection.ipynb`.
2. Open the existing notebook, run the cells creating `safe_model`, `X_test_safe`, and `y_test_safe`, then paste and execute the code from `EXPORT_MODEL_CELL.py` as a new notebook cell.
3. In the PowerShell terminal, from the `MalwareDetection` folder with `.venv` activated, run:

   ```powershell
   python -m pip install -r DroidScope_Web_Demo/requirements.txt
   python -m streamlit run DroidScope_Web_Demo/app.py
   ```

4. Your browser will open a local site (usually `http://localhost:8501`). Choose **Analyze application**, then select a record and click the analyze button.

**Important:** Use the same Python virtual environment for model export and for Streamlit. A `joblib` model file can execute code when loaded; load only files you created or otherwise trust.

## Expected structure

```
MalwareDetection/
  .venv/
  malware_detection.ipynb
  DroidScope_Web_Demo/
    app.py
    EXPORT_MODEL_CELL.py
    requirements.txt
    README.md
    .streamlit/config.toml
    assets/
      model.joblib         # generated locally; not included in ZIP
      demo_samples.csv     # generated locally; not included in ZIP
```

## Experimental results (recorded in local notebook)

The initial conventional random split shared identical feature patterns between training and test examples for 808/893 test records (90.48%). A group-aware split eliminated this exact pattern overlap, and evaluation over five group-aware folds yielded:

| Fold | Test records | Accuracy | Malware recall | Malware F1 |
|---:|---:|---:|---:|---:|
| 1 | 971 | 99.79% | 100.00% | 99.87% |
| 2 | 873 | 95.76% | 94.81% | 97.26% |
| 3 | 874 | 95.88% | 94.96% | 97.34% |
| 4 | 873 | 95.88% | 94.81% | 97.33% |
| 5 | 873 | 98.74% | 98.70% | 99.20% |

Mean unweighted fold accuracy: **97.21%**. Mean malware F1: **98.20%**. Two distinct feature patterns had conflicting labels. Results concern the available dataset, not guaranteed performance on unseen APKs or malware families. The website's saved `safe_model` is the single first-fold classifier, **not** an ensemble of the five evaluation models.

## Demonstration

For the class demo: show the Overview screen, analyze two distinct held-out records, review active features and scores, then show Evaluation and explain why the five-fold accuracy is more informative than a single perfect test split. Describe the source implementation and your own added experiments accurately.
