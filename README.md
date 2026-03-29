# 🛡️ Smart Guardian NIDS  
### AI-Based Network Intrusion Detection System

---

## 📌 Overview
The **Smart Guardian NIDS** is a machine learning-based system designed to detect and classify network intrusions based on connection data.  

The system analyzes network traffic features and predicts:
- The type of attack (e.g., Probe, DoS, R2L, U2R)
- The severity level of the threat  

It provides an interactive interface using **Streamlit**, allowing users to input data manually or upload CSV files for batch prediction.

---

## 🎥 Demo Video

🔐 **Smart Guardian NIDS – Network Intrusion Detection System**

▶️ [Click here to watch the demo](https://youtu.be/xbsa9lCXIEg)


## 🎯 Key Features
- 🔍 Network intrusion detection using machine learning  
- 📊 Attack classification (Probe, DoS, etc.)  
- ⚠️ Threat severity estimation  
- 🧠 Best-performing model: **Random Forest**  
- 🖥️ Interactive UI with Streamlit  
- 📁 CSV upload for batch predictions  
- 📈 Visualization using Plotly  

---

## 🧰 Technologies & Tools
- Python 3.x  
- Streamlit  
- Pandas  
- Joblib  
- Plotly  
- Scikit-learn  

---
## 📒 Model Training Notebook

The model was trained using a Jupyter/Colab notebook available here:

- notebooks/model_training.ipynb

This notebook includes:
- Data preprocessing
- Model training
- Evaluation

---

## 🤖 Machine Learning Model
The system is built using multiple machine learning models.  

✔ The **Random Forest model** achieved the best performance and is used as the primary model.  

📁 Other trained models are available in the `models/` directory for comparison and experimentation.

---

## 📊 Input Features

The model uses multiple network connection features, including:

- duration  
- src_bytes  
- dst_bytes  
- count  
- srv_count  
- logged_in  
- num_failed_logins  
- serror_rate  
- rerror_rate  
- same_srv_rate  
- diff_srv_rate  
- dst_host_serror_rate  
- dst_host_rerror_rate  

These features help the model analyze traffic behavior and detect anomalies.

---

## 🖥️ User Interface (Streamlit)

The system provides two input methods:

### 1️⃣ Manual Input
Users can manually enter connection features through the sidebar.

### 2️⃣ CSV Upload
Users can upload a CSV file containing multiple connections for batch prediction.

---

## 📁 Project Structure

Smart-Guardian-NIDS/
│
├── app/                        # Main application (Streamlit)
│   └── app.py                 # Streamlit UI (main interface)
│
├── models/                    # Trained models
│   └── random_forest.pkl     # Your main model (best model)
│
├── data/                      # Sample data (NOT full dataset)
│   └── sample_data.csv       # Example input for testing
│
├── notebooks/                 # Jupyter / Colab notebooks
│   └── training.ipynb        # Model training notebook
│
├── src/                       # Core logic (optional but professional)
│   ├── preprocessing.py
│   ├── prediction.py
│   └── utils.py
│
├── results/                   # Output examples
│   └── predictions.png
│
├── requirements.txt           # Dependencies
├── README.md                  # Project documentation
└── .gitignore

---

## 🚀 Installation & Usage

### 1. Install dependencies
```bash
pip install -r requirements.txt

streamlit run src/app.py

http://localhost:8501
