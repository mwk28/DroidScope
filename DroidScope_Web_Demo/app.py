"""DroidScope: local Android-feature malware classification demonstration.

This Streamlit frontend is an original, standalone interface for a trained model.
It requires model and example data exported from the user's Jupyter notebook.
"""
from __future__ import annotations

from pathlib import Path
import joblib
import pandas as pd
import streamlit as st

ROOT = Path(__file__).resolve().parent
MODEL_PATH = ROOT / "assets" / "model.joblib"
SAMPLES_PATH = ROOT / "assets" / "demo_samples.csv"

FOLD_RESULTS = pd.DataFrame(
    [
        {"Fold": 1, "Test samples": 971, "Accuracy": 0.997940, "Precision": 0.997481, "Recall": 1.000000, "F1": 0.998739},
        {"Fold": 2, "Test samples": 873, "Accuracy": 0.957617, "Precision": 0.998480, "Recall": 0.948052, "F1": 0.972613},
        {"Fold": 3, "Test samples": 874, "Accuracy": 0.958810, "Precision": 0.998485, "Recall": 0.949568, "F1": 0.973412},
        {"Fold": 4, "Test samples": 873, "Accuracy": 0.958763, "Precision": 1.000000, "Recall": 0.948052, "F1": 0.973333},
        {"Fold": 5, "Test samples": 873, "Accuracy": 0.987400, "Precision": 0.997085, "Recall": 0.987013, "F1": 0.992023},
    ]
)

st.set_page_config(page_title="DroidScope | Android Threat Analyzer", page_icon="🛡️", layout="wide", initial_sidebar_state="expanded")

st.markdown(
    """
    <style>
      .stApp { background: radial-gradient(ellipse at 65% -14%, rgba(31,122,154,.16), transparent 43%), #08111f; }
      [data-testid="stSidebar"] { background: #0c1829; border-right: 1px solid #223047; }
      .block-container { max-width: 1220px; padding-top: 2.0rem; }
      h1, h2, h3 { letter-spacing: -0.035em; }
      .hero { padding: 2.1rem 2.3rem; border-radius: 20px;
        background: linear-gradient(112deg, #10344e 0%, #102236 54%, #13243b 100%);
        border: 1px solid #2d5064; margin: 0.5rem 0 1.7rem; }
      .eyebrow { color: #65e2d3; font-size: .79rem; letter-spacing: .16em; font-weight: 750; }
      .hero-title { color: #f2f8ff; font-size: clamp(2rem, 3.4vw, 3.25rem); font-weight: 800; line-height: 1.12; margin: .6rem 0; }
      .hero-sub { color: #b8c8d8; max-width: 720px; font-size: 1rem; line-height: 1.6; }
      .section-line { color: #9db3c7; text-transform: uppercase; font-weight: 700; letter-spacing: .12em; font-size: .78rem; margin: 1.4rem 0 .9rem; }
      .result-box { border: 1px solid #32566c; background: #0d2335; border-radius: 16px; padding: 1.4rem 1.7rem; margin: 1rem 0; }
      .result-label { color: #90aabd; font-size: .8rem; letter-spacing: .11em; text-transform: uppercase; }
      .result-positive { color: #7de6bf; font-size: 2rem; font-weight: 800; margin: .3rem 0; }
      .result-negative { color: #ff8f92; font-size: 2rem; font-weight: 800; margin: .3rem 0; }
      .result-description { color: #c4d1dc; font-size: .9rem; }
      div[data-testid="stMetric"] { background: #102036; border: 1px solid #24394f; border-radius: 13px; padding: .9rem 1rem; }
      div.stButton > button[kind="primary"] { background: #56d4c3; color: #06222a; border-radius: 10px; font-weight: 750; border: 0; }
      div.stButton > button[kind="primary"]:hover { background: #7de6d7; color: #06222a; }
      .muted-note { color: #9fb0c2; font-size: .88rem; }
    </style>
    """,
    unsafe_allow_html=True,
)

@st.cache_resource(show_spinner="Loading trained classifier…")
def get_model():
    # Load only a model file you personally generated in your local notebook.
    return joblib.load(MODEL_PATH)

@st.cache_data(show_spinner="Loading evaluation examples…")
def get_samples():
    return pd.read_csv(SAMPLES_PATH)


def class_text(value: int) -> str:
    return "MALWARE" if int(value) == 1 else "GOODWARE"


def model_prediction(model, frame: pd.DataFrame) -> tuple[int, float]:
    predicted_class = int(model.predict(frame)[0])
    classes = list(model.named_steps["rf"].classes_)
    malware_prob = float(model.predict_proba(frame)[0][classes.index(1)])
    return predicted_class, malware_prob


def show_prediction(model, features: pd.DataFrame, actual: int | None = None) -> None:
    predicted_class, malware_prob = model_prediction(model, features)
    label_color = "result-negative" if predicted_class == 1 else "result-positive"
    st.markdown(
        '<div class="result-box">'
        '<div class="result-label">Model classification</div>'
        f'<div class="{label_color}">{class_text(predicted_class)}</div>'
        f'<div class="result-description">Model malware score: <b>{malware_prob:.1%}</b></div>'
        '</div>',
        unsafe_allow_html=True,
    )
    c1, c2, c3 = st.columns(3)
    c1.metric("Malware score", f"{malware_prob:.1%}")
    c2.metric("Active input features", str(int(features.iloc[0].eq(1).sum())))
    if actual is not None:
        c3.metric("Known label", class_text(actual).title())
        if predicted_class == actual:
            st.success("Prediction matches this dataset record's label.")
        else:
            st.warning("Prediction does not match this dataset record's label.")
    else:
        c3.metric("Ground truth", "Unknown")
    st.caption("This is a classifier output, NOT a verified malware-risk percentage or an APK scan.")
    active_features = features.columns[features.iloc[0].eq(1)].tolist()
    with st.expander(f"View {len(active_features)} active permission / API features", expanded=True):
        if active_features:
            st.dataframe(pd.DataFrame({"Enabled feature": active_features}), use_container_width=True, hide_index=True)
        else:
            st.info("No features were enabled for this sample.")
    with st.expander("Model insights: top 10 features (global)"):
        importance = pd.Series(
            model.named_steps["rf"].feature_importances_,
            index=features.columns,
        ).nlargest(10)
        st.bar_chart(importance, horizontal=True, color="#56d4c3")
        st.caption("Global feature importance is not a case-specific explanation or proof that a permission is malicious.")

with st.sidebar:
    st.markdown("### 🛡️ DROID**SCOPE**")
    st.caption("ANDROID THREAT RESEARCH • LOCAL DEMO")
    st.divider()
    page = st.radio("Navigate", ["Overview", "Analyze application", "Custom feature input", "Evaluation"], label_visibility="collapsed")
    st.divider()
    st.caption("MODEL: Random Forest + SMOTEN")
    st.caption("DATASET: TUANDROMD • 241 features")
    st.caption("RESEARCH MODE • Not an antivirus product")

st.markdown(
    '<div class="hero">'
    '<div class="eyebrow">ANDROID SECURITY × MACHINE LEARNING</div>'
    '<div class="hero-title">Threat detection.<br>Made understandable.</div>'
    '<div class="hero-sub">Explore how a Random Forest classifier uses Android permission '
    'and API-call patterns to distinguish malware from goodware, with transparent '
    'evaluation and hands-on predictions.</div>'
    '</div>',
    unsafe_allow_html=True,
)

if page == "Overview":
    st.markdown('<div class="section-line">Experimental summary</div>', unsafe_allow_html=True)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Group-aware mean accuracy", "97.21%")
    c2.metric("Malware mean F1", "98.20%")
    c3.metric("Training/test overlap", "0")
    c4.metric("Evaluated folds", "5")
    st.markdown("### Why this project matters")
    st.write(
        "Android apps may request sensitive permissions and invoke Android APIs. "
        "Patterns across those features can help a machine-learning model screen "
        "apps for malware, but permissions alone are not proof of malicious behavior."
    )
    st.markdown("### One important dataset finding")
    st.info(
        "In an initial random split, 808 out of 893 test records (90.48%) "
        "shared an exact feature pattern with training records. Group-aware "
        "validation removes that exact pattern overlap."
    )
    st.caption("The 97.21% value is an average across five evaluation folds, not the accuracy of a deployed antivirus scanner.")

elif page == "Evaluation":
    st.subheader("Group-aware cross-validation")
    st.write("Each evaluation fold holds out feature-pattern groups that are not present in its training subset.")
    graph = FOLD_RESULTS.set_index("Fold")["Accuracy"].mul(100)
    st.bar_chart(graph, y_label="Accuracy (%)", color="#56d4c3")
    st.dataframe(
        FOLD_RESULTS.style.format({"Accuracy": "{:.2%}", "Precision": "{:.2%}", "Recall": "{:.2%}", "F1": "{:.2%}"}),
        use_container_width=True,
        hide_index=True,
    )
    st.warning(
        "Malware recall dropped to approximately 94.8–95.0% in folds 2–4. "
        "High overall accuracy does not mean all malware is detected. "
        "Also, the dataset contains two feature patterns with conflicting labels."
    )
    st.caption("Results were obtained in the notebook; they are recorded here for classroom presentation.")

else:
    if not MODEL_PATH.exists() or not SAMPLES_PATH.exists():
        st.error("Model or sample data not found. Export them from the notebook before running predictions.")
        st.code("DroidScope_Web_Demo/assets/model.joblib\nDroidScope_Web_Demo/assets/demo_samples.csv", language="text")
        st.info("Open README.md and paste EXPORT_MODEL_CELL.py into a Jupyter cell after your group-aware model has been trained.")
        st.stop()
    try:
        model = get_model()
        samples = get_samples()
    except Exception as exc:
        st.error("Could not load your locally exported model / dataset. Ensure you use the same virtual environment as your notebook.")
        st.exception(exc)
        st.stop()
    if "actual_label" not in samples.columns:
        st.error("demo_samples.csv needs an 'actual_label' column. Re-run the export notebook cell.")
        st.stop()
    feature_names = [column for column in samples.columns if column != "actual_label"]
    if page == "Analyze application":
        st.subheader("Analyze a held-out dataset application")
        st.write("Select an existing TUANDROMD test record. The model has not used this record to fit its parameters.")
        record_id = st.number_input("Application record", min_value=0, max_value=len(samples) - 1, value=min(234, len(samples) - 1), step=1)
        if st.button("🔎 Analyze application", type="primary", use_container_width=True):
            sample = samples.iloc[[record_id]][feature_names].copy()
            actual_label = int(samples.iloc[record_id]["actual_label"])
            show_prediction(model, sample, actual_label)
    elif page == "Custom feature input":
        st.subheader("Custom Android feature pattern")
        st.write("Choose permission and API-call features, then classify the resulting binary pattern.")
        st.warning("Custom combinations may be unrealistic or unlike any real APK; treat their predictions as experimental.")
        chosen = st.multiselect("Select active features", options=feature_names, default=[], placeholder="Search for INTERNET, RECEIVE_SMS, ...")
        if st.button("🔎 Classify selected pattern", type="primary", use_container_width=True):
            custom = pd.DataFrame(0.0, index=[0], columns=feature_names)
            if chosen:
                custom.loc[0, chosen] = 1.0
            show_prediction(model, custom, None)
            st.caption("All features not selected above are set to 0. No ground-truth label is available for this invented input.")
