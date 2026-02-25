from flask import Flask, request, jsonify, send_file
import joblib
import pandas as pd
import numpy as np
import string
from flask_cors import CORS
from io import BytesIO

# Load the pre-trained model
xgb_classifier_joblib = joblib.load("final_model_joblib")

# Load the keyword lists
sql_keywords = pd.read_csv('C:\\Users\\21man\\OneDrive\\Desktop\\Vulnerbility prediction\\dataset\\SQLKeywords.txt', index_col=False)
js_keywords = pd.read_csv("C:\\Users\\21man\\OneDrive\\Desktop\\Vulnerbility prediction\\dataset\\JavascriptKeywords.txt", index_col=False)

# Initialize the Flask app
app = Flask(__name__)
CORS(app)

# Function to calculate features for the prediction
def calculate_features(payload):
    features = {}
    payload = str(payload)
    features['length'] = len(payload)
    features['non-printable'] = len([1 for letter in payload if letter not in string.printable])
    features['punctuation'] = len([1 for letter in payload if letter in string.punctuation])
    features['min-byte'] = min(bytearray(payload, 'utf-8'))
    features['max-byte'] = max(bytearray(payload, 'utf-8'))
    features['mean-byte'] = np.mean(bytearray(payload, 'utf-8'))
    features['std-byte'] = np.std(bytearray(payload, 'utf-8'))
    features['distinct-byte'] = len(set(bytearray(payload, 'utf-8')))
    features['sql-keywords'] = len([1 for keyword in sql_keywords['Keyword'] if str(keyword).lower() in payload.lower()])
    features['js-keywords'] = len([1 for keyword in js_keywords['Keyword'] if str(keyword).lower() in payload.lower()])

    payload_df = pd.DataFrame(features, index=[0])
    return payload_df

# Define the prediction route
@app.route('/predict', methods=['POST'])
def predict():
    data = request.get_json()
    payload = data.get("text", "")

    # Calculate features and make a prediction
    payload_df = calculate_features(payload)
    prediction = xgb_classifier_joblib.predict(payload_df)

    # Calculate accuracy (example, adjust as necessary)
    accuracy = 0.95  # This should be the actual accuracy value, calculated or retrieved

    # Return result as JSON with accuracy
    result = {
        "payload": payload,
        "is_malicious": bool(prediction[0]),
        "status_code": 403 if prediction[0] > 0 else 200,
        "accuracy": accuracy  # Add accuracy data
    }

    return jsonify(result)

# Define the bulk prediction route
@app.route('/bulk-predict', methods=['POST'])
def bulk_predict():
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files['file']
    try:
        # Load Excel file
        data = pd.read_excel(file)
        if 'payload' not in data.columns:
            return jsonify({"error": "'payload' column not found in file"}), 400

        # Extract features and predict for each row
        features = data['payload'].apply(calculate_features)
        feature_df = pd.concat(features.tolist(), axis=0)
        predictions = xgb_classifier_joblib.predict(feature_df)
        confidences = xgb_classifier_joblib.predict_proba(feature_df)[:, 1]  # Confidence for malicious class

        # Add predictions and confidence scores to the DataFrame
        data['is_malicious'] = predictions
        data['confidence'] = confidences
        data['status_code'] = data['is_malicious'].apply(lambda x: 403 if x > 0 else 200)

        # Save to a BytesIO stream
        output = BytesIO()
        data.to_csv(output, index=False)
        output.seek(0)

        return send_file(output, as_attachment=True, download_name='predictions.csv', mimetype='text/csv')

    except Exception as e:
        return jsonify({"error": str(e)}), 500


if __name__ == '__main__':
    app.run(debug=True)
