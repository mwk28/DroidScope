# Android Malware Detection with Machine Learning

![Python](https://img.shields.io/badge/Python-3.10%2B-blue)
![scikit-learn](https://img.shields.io/badge/scikit--learn-ML-F7931E)
![Jupyter](https://img.shields.io/badge/Jupyter-Notebook-orange)

Binary classification of Android apps as **malware** or **goodware** from their requested permissions, using the TUANDROMD dataset. The notebook covers the full workflow: data cleaning, stratified splitting, class balancing with SMOTEN, model training, hyperparameter tuning and evaluation.

A write-up of the project is available in [`Malware Detection.pdf`](Malware%20Detection.pdf).

## Results

Evaluated on a held-out, stratified 20% test set (893 apps: 713 malware, 180 goodware).

| Model | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Logistic Regression | 98.5% | 99.2% | 99.0% | 99.1% |
| Random Forest (100 trees) | 99.8% | 99.7% | 100% | 99.9% |
| Random Forest (GridSearchCV-tuned) | 100% | 100% | 100% | 100% |

- Random Forest detects **every malware sample** in the test set (0 false negatives).
- Best tuned parameters: `max_depth=None`, `max_features="log2"`, `n_estimators=50` (5-fold CV accuracy 99.4%).
- Scores this high suggest the dataset is easily separable on permission features. Near-duplicate apps across the train/test split may inflate them, so treat them as an upper bound rather than real-world performance.

## Dataset

[TUANDROMD](https://www.kaggle.com/datasets/joebeachcapital/tuandromd) (Tezpur University Android Malware Dataset), downloaded automatically through `kagglehub`.

- 4,465 apps: 3,565 malware and 899 goodware (about 80/20 imbalance)
- 241 permission/API-call features plus the `Label` column

## Method

1. Load the data and inspect its structure and class balance
2. Drop rows with missing labels and encode `malware` as 1, `goodware` as 0
3. Stratified 80/20 train/test split (`random_state=42`)
4. Balance the **training set only** with SMOTEN, so no synthetic samples leak into the test set
5. Train Logistic Regression and Random Forest baselines
6. Tune Random Forest with `GridSearchCV` (5-fold CV over `n_estimators`, `max_features`, `max_depth`)
7. Evaluate with accuracy, precision, recall, F1, classification report and confusion matrices
8. Plot the top 10 most important features

## Tech stack

Python · pandas · NumPy · scikit-learn · imbalanced-learn · Matplotlib · Jupyter

## Run it

```bash
git clone https://github.com/danialtavakoli/MalwareDetection.git
cd MalwareDetection
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
jupyter notebook malware_detection.ipynb
```

The first run downloads the dataset from Kaggle via `kagglehub`; a Kaggle account may be required.

## Repository contents

```
malware_detection.ipynb   # full analysis and modelling
Malware Detection.pdf     # project report
requirements.txt          # dependencies
```
