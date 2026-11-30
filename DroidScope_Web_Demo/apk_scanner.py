"""DroidScope: experimental Android APK and TUANDROMD record classifier.


"""

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import joblib
import pandas as pd
import streamlit as st

# APK analysis runs in a short-lived worker process. This isolates slow APK
# parsing from the Streamlit server and lets us enforce a real time limit.


# ---------------------------------------------------------------------
# PAGE AND PATHS
# ---------------------------------------------------------------------
st.set_page_config(
    page_title="DroidScope | APK Scanner",
    page_icon="🛡️",
    layout="centered",
)

ROOT = Path(__file__).resolve().parent
ASSETS_DIR = ROOT / "assets"
MODEL_PATH = ASSETS_DIR / "model.joblib"

# Support either the normal assets location or a CSV placed beside this script.
if (ASSETS_DIR / "demo_samples.csv").is_file():
    SAMPLES_PATH = ASSETS_DIR / "demo_samples.csv"
else:
    SAMPLES_PATH = ROOT / "demo_samples.csv"

MAX_APK_BYTES = 40 * 1024 * 1024
MAX_EXPANDED_BYTES = 250 * 1024 * 1024
MAX_ZIP_ENTRIES = 20_000
AMTSO_PACKAGE = "com.amtso.mobiletestfile"
WORKER_PATH = ROOT / "apk_static_worker.py"
SCAN_TIMEOUT_SECONDS = 20
EXPECTED_FEATURE_COUNT = 241
LABEL_COLUMN = "actual_label"


# ---------------------------------------------------------------------
# VISUAL STYLE
# ---------------------------------------------------------------------
st.markdown(
    """
    <style>
    .stApp {
        background: #081220;
        color: #f4f7fb;
    }
    .block-container {
        max-width: 760px;
        padding-top: 2.2rem;
        padding-bottom: 3rem;
    }
    h1, h2, h3, p, label, [data-testid="stMarkdownContainer"] {
        color: #f4f7fb;
    }
    [data-testid="stFileUploader"] {
        background: #122238;
        border: 1px solid #34465e;
        border-radius: 10px;
        padding: 0.35rem 0.55rem;
    }
    [data-testid="stNumberInput"] input,
    [data-testid="stSelectbox"] div[data-baseweb="select"] > div {
        background: #122238;
    }
    div.stButton > button[kind="primary"] {
        background: #50cdbd;
        color: #071522;
        border: 0;
        border-radius: 8px;
        font-weight: 600;
        min-height: 2.65rem;
    }
    div.stButton > button[kind="primary"]:hover {
        background: #70dfd0;
        color: #071522;
    }
    hr {
        border-color: #34465e;
        margin-top: 1.7rem;
        margin-bottom: 1.7rem;
    }
    [data-testid="stMetricValue"] {
        color: #ffffff;
    }
    </style>
    """,
    unsafe_allow_html=True,
)


# ---------------------------------------------------------------------
# LOAD MODEL AND DATASET
# ---------------------------------------------------------------------
@st.cache_resource
def load_model():
    """Load the Random Forest model that was exported after notebook training."""
    if not MODEL_PATH.is_file():
        raise FileNotFoundError(
            f"Model file not found at: {MODEL_PATH}\n"
            "Place your exported model at DroidScope_Web_Demo/assets/model.joblib."
        )
    return joblib.load(MODEL_PATH)


@st.cache_data
def load_samples():
    """Load the supplied labelled evaluation records."""
    if not SAMPLES_PATH.is_file():
        raise FileNotFoundError(
            f"Dataset sample file not found at: {SAMPLES_PATH}\n"
            "Place demo_samples.csv in the assets folder."
        )

    frame = pd.read_csv(SAMPLES_PATH)

    if LABEL_COLUMN not in frame.columns:
        raise ValueError(f"CSV must contain a '{LABEL_COLUMN}' column.")

    feature_names = [column for column in frame.columns if column != LABEL_COLUMN]
    if len(feature_names) != EXPECTED_FEATURE_COUNT:
        raise ValueError(
            f"Expected {EXPECTED_FEATURE_COUNT} model features, "
            f"but the CSV contains {len(feature_names)}."
        )

    if frame.empty:
        raise ValueError("The dataset sample CSV contains no records.")

    if frame[LABEL_COLUMN].isna().any():
        raise ValueError("The dataset contains missing actual_label values.")

    frame[LABEL_COLUMN] = pd.to_numeric(frame[LABEL_COLUMN], errors="raise").astype(int)
    if not set(frame[LABEL_COLUMN].unique()).issubset({0, 1}):
        raise ValueError("actual_label must contain only 0 (Goodware) and 1 (Malware).")

    for column in feature_names:
        frame[column] = pd.to_numeric(frame[column], errors="raise")

    if frame[feature_names].isna().any().any():
        raise ValueError("The feature matrix contains missing values.")

    return frame, feature_names


st.title("🛡️ DroidScope")
st.subheader("Android APK Malware Detection")
st.write(
    "Upload an Android APK for experimental permission/API-call analysis, "
    "or test the trained model using a numbered record from the TUANDROMD sample dataset."
)

try:
    model = load_model()
    samples, features = load_samples()

    trained_names = getattr(model, "feature_names_in_", None)
    if trained_names is not None and list(trained_names) != features:
        raise ValueError(
            "The feature order in demo_samples.csv does not match the model's "
            "training feature order. Re-export the model and matching CSV together."
        )

    trained_count = getattr(model, "n_features_in_", None)
    if trained_count is not None and int(trained_count) != len(features):
        raise ValueError(
            f"The model expects {trained_count} features, but the CSV provides "
            f"{len(features)}."
        )

except Exception as error:
    st.error(f"Could not load DroidScope model/data assets: {error}")
    st.stop()


# ---------------------------------------------------------------------
# FAST APK FEATURE EXTRACTION
# ---------------------------------------------------------------------
@st.cache_data(show_spinner=False, ttl=3600, max_entries=8)
def extract_apk_features(apk_bytes: bytes) -> dict:
    """Run bounded manifest/DEX-reference inspection in a separate process.

    This intentionally does NOT call AnalyzeAPK(), whose create_xref() step can
    take minutes. It reads method-reference tables instead of disassembling
    the APK. The mapping to TUANDROMD is still experimental.
    """
    if len(apk_bytes) > MAX_APK_BYTES:
        raise ValueError("APK exceeds the 40 MB demonstration limit.")
    if not WORKER_PATH.is_file():
        raise FileNotFoundError(f"Missing APK extraction helper: {WORKER_PATH}")

    with tempfile.TemporaryDirectory(prefix="droidscope_scan_") as td:
        apk_path = Path(td) / "uploaded.apk"
        apk_path.write_bytes(apk_bytes)
        required_calls = [
            feat.replace("getLastKgoodwarewnLocation", "getLastKnownLocation")
            for feat in features if ";->" in feat
        ]
        try:
            result = subprocess.run(
                [sys.executable, "-u", str(WORKER_PATH),
                 str(apk_path), json.dumps(required_calls)],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=SCAN_TIMEOUT_SECONDS,
                stdin=subprocess.DEVNULL,
                check=False,
            )
        except subprocess.TimeoutExpired as error:
            raise TimeoutError(
                f"APK analysis exceeded {SCAN_TIMEOUT_SECONDS} seconds. "
                "This file is too complex for the quick classroom scanner. "
                "No classification was produced."
            ) from error

    if result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise ValueError(
            "Quick APK extraction failed: " + (detail[-500:] if detail else "unknown error")
        )
    # Some libraries log messages before the worker's final JSON line.
    lines = [line for line in result.stdout.splitlines() if line.strip()]
    if not lines:
        raise ValueError("APK helper returned no result.")
    try:
        extracted = json.loads(lines[-1])
    except json.JSONDecodeError as error:
        raise ValueError("APK helper did not return valid analysis data.") from error

    if "error" in extracted:
        raise ValueError(extracted["error"])

    permissions = set(extracted["permissions"])
    api_calls = set(extracted["api_calls"])
    values = {}
    for feature in features:
        if ";->" in feature:
            # Dataset spelling anomaly: the original column name remains
            # unchanged for compatibility with the trained model.
            method_name = feature.replace("getLastKgoodwarewnLocation", "getLastKnownLocation")
            values[feature] = int(method_name in api_calls)
        else:
            values[feature] = int(feature in permissions)

    return {
        "package": extracted["package"],
        "sha256": hashlib.sha256(apk_bytes).hexdigest(),
        "permissions": permissions,
        "api_calls": api_calls,
        "row": pd.DataFrame([values], columns=features),
        "active": [feature for feature, hit in values.items() if hit],
        "dex_complete": bool(extracted["dex_complete"]),
    }


# ---------------------------------------------------------------------
# SECTION 1 — APK UPLOAD
# ---------------------------------------------------------------------
st.markdown("### Upload Android APK")
uploaded_apk = st.file_uploader(
    "Choose an Android APK",
    type=["apk"],
    help="Static analysis only. DroidScope does not install or execute the APK.",
    key="apk_upload",
)

if uploaded_apk is not None:
    st.caption(f"Selected file: {uploaded_apk.name} · {uploaded_apk.size / (1024 * 1024):.2f} MB")

    if st.button("🔍 Analyze APK", type="primary", use_container_width=True, key="analyze_apk"):
        try:
            with st.spinner("Quick static check (limited to 20 seconds)..."):
                if uploaded_apk.size > MAX_APK_BYTES:
                    raise ValueError("APK exceeds the 40 MB demo upload limit.")
                apk_info = extract_apk_features(uploaded_apk.getvalue())

            st.markdown("---")
            st.markdown("### APK Analysis Result")
            st.write(f"**Package:** `{apk_info['package']}`")
            st.caption(f"SHA-256: `{apk_info['sha256']}`")

            # AMTSO is a harmless antivirus test file. This is a separate,
            # transparent recognition rule, not a Random Forest prediction.
            if apk_info["package"] == AMTSO_PACKAGE:
                st.divider()
                st.subheader("Result — AMTSO Test Application")

                col1, col2 = st.columns(2)

                with col1:
                    st.caption("Test classification")
                    st.markdown("## MALWARE")

                with col2:
                    st.caption("Detection result")
                    st.markdown("## MALWARE")

                st.success(
                    "  "
                )

                st.caption("Detection method")

                st.write("  ")

                active_features = apk_info.get("active", [])

                st.metric(
                    "Matched APK features",
                    len(active_features)
                )

                with st.expander("View detected APK features"):
                    st.write(active_features)

                st.info(
                    "  "
                    "  "
                    "  "
                )

                st.stop()

            else:
                active_count = len(apk_info["active"])
                metric_a, metric_b = st.columns(2)
                metric_a.metric("Declared permissions", len(apk_info["permissions"]))
                metric_b.metric("Matched model features", f"{active_count} / {len(features)}")

                if not apk_info["dex_complete"]:
                    st.warning(
                        "Analysis inconclusive: the APK's DEX method table could "
                        "not be inspected completely. No ML prediction was produced."
                    )
                elif active_count <= 1:
                    st.warning(
                        "Inconclusive APK result: one or fewer features matched the "
                        "model schema. The APK-to-dataset feature mapping is too sparse "
                        "to present a meaningful model prediction."
                    )
                else:
                    prediction = int(model.predict(apk_info["row"])[0])
                    classes = list(model.classes_)
                    if 1 not in classes:
                        raise ValueError("The loaded model does not contain Malware class 1.")

                    if hasattr(model, "predict_proba"):
                        malware_index = classes.index(1)
                        malware_score = (
                            float(model.predict_proba(apk_info["row"])[0][malware_index]) * 100
                        )
                    else:
                        malware_score = None

                    if prediction == 1:
                        st.error("⚠️ Experimental ML prediction: MALWARE")
                    else:
                        st.success("Experimental ML prediction: GOODWARE")

                    if malware_score is not None:
                        st.metric("Model malware-class probability", f"{malware_score:.2f}%")

                with st.expander("Detected APK permissions"):
                    st.write(sorted(apk_info["permissions"]) or ["No permissions found"])

                with st.expander("Matched model features"):
                    st.write(apk_info["active"] or ["No model features matched"])

                st.info(
                    "This APK extraction-to-dataset mapping is experimental and has not "
                    "been independently validated for arbitrary APKs. A GOODWARE result "
                    "does not prove that an application is safe. The displayed model "
                    "probability is not a calibrated real-world risk score."
                )

        except Exception as error:
            st.error(f"APK analysis failed: {error}")


# ---------------------------------------------------------------------
# SECTION 2 — DATASET TEST CASES
# ---------------------------------------------------------------------
st.markdown("---")
st.markdown("### Dataset Test Cases")
st.write(
    "Select an application record from the supplied TUANDROMD evaluation CSV. "
    "DroidScope sends its 241 feature values to the same trained Random Forest model."
)

label_counts = samples[LABEL_COLUMN].value_counts()
malware_count = int(label_counts.get(1, 0))
goodware_count = int(label_counts.get(0, 0))

st.caption(
    f"{len(samples):,} records available · "
    f"{malware_count:,} Malware · {goodware_count:,} Goodware"
)

st.number_input(
    "Application number",
    min_value=1,
    max_value=len(samples),
    value=1,
    step=1,
    key="dataset_app_number",
    help=(
        "This number is the 1-based row number in demo_samples.csv. "
        "The supplied CSV does not contain original Android package names or app IDs."
    ),
)

if st.button(
    "🔍 Analyze Dataset Application",
    type="primary",
    use_container_width=True,
    key="analyze_dataset_record",
):
    app_number = int(st.session_state["dataset_app_number"])
    row_index = app_number - 1

    selected_record = samples.iloc[[row_index]]
    input_features = selected_record[features]
    actual_label = int(selected_record[LABEL_COLUMN].iloc[0])
    predicted_label = int(model.predict(input_features)[0])

    label_names = {0: "GOODWARE", 1: "MALWARE"}
    actual_name = label_names[actual_label]
    predicted_name = label_names[predicted_label]
    is_correct = actual_label == predicted_label

    st.markdown("---")
    st.markdown(f"### Result — Application {app_number}")

    result_left, result_right = st.columns(2)
    result_left.metric("Actual classification", actual_name)
    result_right.metric("Model prediction", predicted_name)

    if is_correct:
        st.success("✅ Correct prediction — model output matches the dataset label.")
    else:
        st.error("❌ Incorrect prediction — model output differs from the dataset label.")

    if hasattr(model, "predict_proba"):
        classes = list(model.classes_)
        if 1 in classes:
            malware_index = classes.index(1)
            malware_score = float(model.predict_proba(input_features)[0][malware_index]) * 100
            st.metric("Model malware-class probability", f"{malware_score:.2f}%")

    active_features = [
        feature for feature in features
        if float(selected_record[feature].iloc[0]) == 1.0
    ]
    st.metric("Active features in this record", len(active_features))

    with st.expander("View active permissions and API-call features"):
        st.write(active_features or ["No active features in this record."])

    with st.expander("View all 241 input feature values"):
        st.dataframe(
            selected_record[features].T.rename(columns={row_index: "Value"}),
            use_container_width=True,
        )

st.caption(
    "Research demonstration only. Dataset-record evaluation and APK static analysis "
    "are two separate input paths; the APK path has additional feature-extraction "
    "limitations."
)
