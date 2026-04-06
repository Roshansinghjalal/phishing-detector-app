import streamlit as st
import joblib
import json
from feature_extractor import extract_features

# Load model
model = joblib.load("phishing_model_deployable.pkl")

# Load feature order
with open("deployable_feature_columns.json", "r") as f:
    feature_columns = json.load(f)

st.set_page_config(page_title="Phishing Website Detector", page_icon="🔍")

st.title("Phishing Website Detector")
st.write("Enter a website URL to check whether it looks legitimate or phishing.")

url = st.text_input("Enter Website URL", placeholder="https://example.com")

if st.button("Check Website"):
    if not url.strip():
        st.warning("Please enter a URL.")
    else:
        try:
            features_df = extract_features(url)

            for col in feature_columns:
                if col not in features_df.columns:
                    features_df[col] = 0

            features_df = features_df[feature_columns]

            prediction = model.predict(features_df)[0]
            probability = model.predict_proba(features_df)[0][1]

            st.subheader("Prediction Result")

            if prediction == 1:
                st.error("Phishing Website Detected")
                st.write(f"Phishing Probability: {probability:.2%}")
            else:
                st.success("Legitimate Website")
                st.write(f"Legitimate Probability: {(1 - probability):.2%}")

            st.subheader("Extracted Features")
            st.dataframe(features_df)

        except Exception as e:
            st.error(f"An error occurred: {str(e)}")
