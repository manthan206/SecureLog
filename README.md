🔐 SecureLog – Security Log Analyzer & Threat Detection Dashboard

SecureLog is a web-based security log analysis and threat detection platform designed to analyze web server access logs, identify suspicious activities, detect potential security threats, and monitor unusual traffic patterns.

The application combines rule-based threat detection with Machine Learning anomaly detection using the Isolation Forest algorithm. It provides a centralized dashboard for security monitoring and generates downloadable PDF security reports.

🚀 Project Overview

Web servers generate large volumes of access logs containing information about incoming requests, response codes, client IP addresses, and requested resources.

Manually analyzing these logs can be time-consuming and may make it difficult to identify suspicious activity.

SecureLog addresses this problem by automating log analysis and highlighting potentially malicious behavior through predefined detection rules and machine learning.

✨ Key Features

1. Log Ingestion and Parsing

Upload Apache access log files.

Parse IP addresses, timestamps, HTTP methods, endpoints, status codes, and response sizes.

Store structured log events in an SQLite database.

Handle invalid log entries.

2. Rule-Based Threat Detection

Detects suspicious patterns using predefined security rules:

Repeated Login Failures: Identifies multiple failed login attempts.

SQL Injection Indicators: Detects suspicious SQL-related patterns in request URLs.

Cross-Site Scripting (XSS) Indicators: Identifies potentially suspicious script-related input.

Directory Traversal Indicators: Detects suspicious path traversal patterns.

Excessive 404 Responses: Identifies repeated requests for unavailable resources.

Sensitive Endpoint Scanning: Detects repeated access attempts to sensitive endpoints.

3. Machine Learning Anomaly Detection

Uses the Isolation Forest algorithm from Scikit-learn.

Analyzes traffic behavior based on IP addresses.

Extracts request-related features, including:

Total requests

Unique endpoints

Failed requests

Not-found requests

Server error responses

Identifies statistically unusual traffic patterns.

Note: Machine learning anomalies are indicators for further investigation, not confirmed security attacks.

4. Security Monitoring Dashboard

Professional dark-themed security dashboard.

Total log events and threat statistics.

Unique source IP monitoring.

HTTP response activity visualization.

Threat severity distribution.

Recent security alerts.

Machine learning anomaly results.

5. PDF Security Reports

Generate downloadable PDF reports.

Executive security summary.

Total analyzed log events.

Rule-based detection results.

Machine learning anomaly findings.

Security recommendations.

🛠️ Technology Stack

Component

Technologies

Backend

Python, FastAPI

Frontend

HTML5, CSS3, JavaScript

Data Visualization

Chart.js

Database

SQLite

Machine Learning

Scikit-learn, Isolation Forest

Data Processing

Pandas

PDF Generation

ReportLab

Testing

Pytest

Containerization

Docker

🏗️ System Architecture

             User
              |
              v
       SecureLog Dashboard
       HTML, CSS, JavaScript
              |
              v
        FastAPI Backend
              |
       Log Upload & Parsing
              |
              v
          SQLite DB
              |
        +-----+------+
        |            |
        v            v
  Rule-Based      ML Anomaly
  Detection       Detection
        |            |
        v            v
    Security      ML Anomaly
     Alerts        Results
        |            |
        +-----+------+
              |
              v
       Dashboard Results
              |
              v

SecureLog/
│
├── backend/
│   ├── main.py
│   ├── database.py
│   │
│   ├── parser/
│   │   ├── __init__.py
│   │   └── apache_parser.py
│   │
│   ├── detection/
│   │   ├── __init__.py
│   │   └── detector.py
│   │
│   ├── ml/
│   │   ├── __init__.py
│   │   └── anomaly_detector.py
│   │
│   └── services/
│       ├── __init__.py
│       └── report_service.py
│
├── frontend/
│   ├── index.html
│   ├── css/
│   │   └── style.css
│   └── js/
│       ├── app.js
│       └── charts.js
│
├── data/
│   └── sample_access.log
│
├── reports/
├── screenshots/
│
├── tests/
│   ├── __init__.py
│   ├── test_api.py
│   ├── test_detection.py
│   ├── test_parser.py
│   └── test_ml.py
│
├── requirements.txt
├── Dockerfile
├── .dockerignore
├── .gitignore
└── README.md

⚙️ Installation and Setup

Prerequisites

Python 3.12 or compatible Python version

pip

Git

Docker Desktop (optional)

Modern web browser

1. Clone the Repository

git clone https://github.com/YOUR-USERNAME/SecureLog.git
cd SecureLog

Replace YOUR-USERNAME with your GitHub username.

2. Create a Virtual Environment

python -m venv .venv

Activate it on Windows:

.venv\Scripts\activate

3. Install Dependencies

python -m pip install -r requirements.txt

4. Start the Backend

From the project root:

uvicorn backend.main:app --reload

Backend URL:

http://127.0.0.1:8000

Interactive API documentation:

http://127.0.0.1:8000/docs

5. Start the Frontend

Open another terminal from the project root:

python -m http.server 5500 --directory frontend

Open the dashboard:

http://127.0.0.1:5500

🐳 Running with Docker

Build the Docker image:

docker build -t securelog .

Run the container:

docker run --name securelog-app -p 8000:8000 securelog

Access the backend:

http://localhost:8000

Stop the container:

docker stop securelog-app

🔗 API Endpoints

Method

Endpoint

Description

GET

/

Application information

GET

/health

Backend health check

POST

/api/upload-logs

Upload and parse log files

GET

/api/logs

Retrieve parsed log events

POST

/api/detect-threats

Run rule-based detection

GET

/api/alerts

Retrieve security alerts

POST

/api/run-ml-analysis

Run ML anomaly detection

GET

/api/ml-alerts

Retrieve ML anomaly results

GET

/api/generate-report

Generate PDF security report

🧪 Testing

SecureLog uses Pytest for automated testing.

Run the test suite:

python -m pytest -v

The tests cover:

Apache access log parsing.

Invalid log entry handling.

Repeated login failure detection.

SQL injection indicator detection.

API health endpoint.

Root endpoint.

🔍 Detection Methodology

SecureLog uses a hybrid approach:

Rule-Based Detection: Predefined conditions identify recognizable suspicious patterns in HTTP access logs.

Machine Learning Detection: Isolation Forest analyzes traffic features and identifies statistically unusual behavior.

Combining these methods provides both explainable rule-based alerts and additional anomaly indicators.

🔒 Security and Ethical Considerations

Designed for defensive security monitoring and educational use.

Use only logs that you own or are authorized to analyze.

Detection results require human investigation and validation.

Machine learning predictions should not be treated as proof of malicious activity.

Avoid uploading logs containing passwords, session tokens, personal information, or other sensitive data.

Do not commit environment secrets or private production logs to GitHub.

🔮 Future Enhancements

Real-time log monitoring.

Support for additional log formats.

Advanced threat correlation.

Time-based anomaly detection.

IP reputation integration.

Email notifications for critical alerts.

Role-based access control.

Improved machine learning evaluation using labeled datasets.

Cloud deployment and centralized monitoring.

🎯 Project Objectives

Automate web server log analysis.

Identify suspicious HTTP request patterns.

Apply machine learning to network and web traffic behavior.

Visualize potential security threats through a dashboard.

Generate structured security reports.

Demonstrate practical applications of Python, cybersecurity, and machine learning.

👨‍💻 Author

Manthan Mahakal

BE Computer Engineering – Cybersecurity

GitHub: Add your GitHub profile link

LinkedIn: Manthan Mahakal

📜 License

This project is developed for educational, academic, and defensive cybersecurity purposes.

A formal open-source license can be added when the repository's licensing terms are decided.