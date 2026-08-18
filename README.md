# OSINT Deep Vulnerability Scanner 🔐

## 📌 Project Overview

**OSINT Deep Vulnerability Scanner** is a Python-based security analysis application designed to perform basic vulnerability and risk assessment on websites, APK files, and original application folders.

The application provides an interactive GUI built with **Tkinter** and allows users to analyze multiple targets, calculate risk scores, compare results, and visualize security-related metrics.

> ⚠️ This project is intended for **educational purposes and authorized security testing only**.

---

## 🚀 Features

### 🌐 Website Scan

* Analyzes CSS and JavaScript resources
* Detects internal and external links
* Checks for potentially exposed files
* Analyzes HTML comments for sensitive keywords
* Checks selected security headers
* Performs basic form analysis
* Extracts publicly available emails and phone numbers
* Generates a website risk score and threat level

### 📱 APK Deep Scan

* Analyzes APK file structure
* Detects `.dex` files
* Detects native `.so` libraries
* Extracts URLs and IP addresses from readable file content
* Searches for suspicious keywords such as passwords, tokens, API keys, secrets, and admin-related strings
* Calculates an APK risk score

### 📂 Original Application Scan

* Scans application folders recursively
* Detects database files such as `.db` and `.sqlite`
* Detects shell scripts
* Extracts URLs and IP addresses from readable files
* Calculates application risk metrics

### 📊 Comparative Analysis

* Compares APK and original application scan results
* Displays file counts and detected metrics
* Calculates the difference between risk scores
* Identifies which target has a higher calculated risk

### 📈 Risk Visualization

* Risk score comparison chart
* Detailed metrics visualization
* Comparison of APK and original application analysis results

---

## 🛠️ Technologies Used

* **Python**
* **Tkinter**
* **Requests**
* **BeautifulSoup4**
* **Regular Expressions**
* **Matplotlib**
* **ZIP File Analysis**
* **Multithreading**
* **OSINT Techniques**

---

## 🖥️ How It Works

1. Launch the Python application.
2. Choose one of the available scan modules.
3. Enter a website URL or select an APK/application folder.
4. The scanner analyzes the selected target.
5. Review the detected metrics and calculated risk score.
6. Use **Compare Results** to compare APK and application analysis.
7. Select **Show Risk Graph** to visualize the results.

---

## 📊 Risk Assessment

The application calculates a basic risk score based on detected indicators.

| Risk Score | Threat Level |
| ---------- | ------------ |
| 0–20       | Low Risk     |
| 21–50      | Medium Risk  |
| Above 50   | High Risk    |

> The risk score is a project-defined heuristic and should not be treated as a professional security certification or complete vulnerability assessment.

---

## 🎯 Key Learning Outcomes

* Python GUI development using Tkinter
* Web resource analysis using Requests and BeautifulSoup
* Basic OSINT data collection techniques
* Regular expression-based pattern detection
* APK and ZIP file structure analysis
* File system scanning
* Risk scoring and comparative analysis
* Data visualization using Matplotlib
* Multithreading for responsive application workflows

---

## 🔮 Future Improvements

* Advanced vulnerability detection
* APK manifest and permission analysis
* Export scan reports to PDF or CSV
* Historical scan result storage
* Improved risk scoring model
* Additional security header checks
* Authentication and API security analysis

---

## ⚠️ Disclaimer

This project is developed strictly for **educational and authorized security testing purposes**. Do not scan websites, applications, APKs, or systems without proper permission from the owner.

---
