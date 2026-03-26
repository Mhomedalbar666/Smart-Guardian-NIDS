# 📊 XSS Dataset

## 📌 Description
This repository contains a dataset for **Cross-Site Scripting (XSS)** detection.

The dataset includes **461 entries** labeled as vulnerable or not vulnerable to XSS attacks.

---

## 📂 Columns

- App Names  
- Permissions  
- API Name  
- Website Name  
- IP Address  
- Location  
- Label (Yes / No)  

---

## 🎯 Purpose

- Support cybersecurity research  
- Train machine learning models  
- Analyze XSS vulnerabilities  

---

## 📥 Usage

Load the dataset using Python:

```python
import pandas as pd

df = pd.read_excel("your-dataset-file.xlsx")
print(df.head())
```

---

## 📜 License

MIT License
