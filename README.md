# Malware Detection using Machine Learning

This project applies machine learning techniques to detect Android malware using the TUANDROMD dataset.  
The task is a binary classification problem: malware (1) vs goodware (0).

---

## Dataset

- Name: TUANDROMD (Tezpur University Android Malware Dataset)
- Source: Kaggle
- 4465 Android applications
- 241 permission-based features
- Target label: Malware / Goodware

---

## Project Pipeline

1. Data loading and preprocessing  
2. Train/Test split (80% / 20%) using stratified sampling  
3. Handling class imbalance using SMOTEN  
4. Training baseline models  
5. Hyperparameter tuning using GridSearchCV  
6. Model evaluation using multiple metrics  

---

## Models Used

- Logistic Regression
- Random Forest

---

## Evaluation Metrics

- Accuracy
- Precision
- Recall
- F1 Score
- Confusion Matrix

---

## Results

Random Forest achieved the best performance, with:

- Accuracy ≈ 99.7%
- Recall = 100%
- F1 Score ≈ 99.8%

The model successfully detected all malware samples with zero false negatives.

---

## Technologies

- Python
- Pandas
- NumPy
- Scikit-learn
- Imbalanced-learn
- Matplotlib
