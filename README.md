# 🔐 Python Security Log Analyzer

A Python cybersecurity project that analyzes authentication logs to identify failed login attempts and suspicious IP addresses.

## 🎯 Project Purpose

The purpose of this project is to demonstrate how Python can be used for basic Security Operations Center (SOC) log analysis.

The program processes security logs and identifies:

- Successful login attempts
- Failed login attempts
- Suspicious IP addresses
- Repeated authentication failures
- Potential high-risk activity

## 🛠️ Technologies Used

- Python 3
- Regular Expressions
- CSV
- Collections
- File Handling
- Exception Handling

## 📂 Project Files

| File | Description |
|---|---|
| `security_log_analyzer.py` | Main Python security analysis program |
| `security.log` | Sample authentication log |
| `security_report.csv` | Generated security report |
| `requirements.txt` | Project dependency information |

## ⚙️ How It Works

1. The program reads the security log.
2. Python extracts IP addresses using regular expressions.
3. Failed login attempts are counted.
4. Successful login attempts are counted.
5. IP addresses with repeated failures are flagged.
6. A CSV security report is generated.
7. Results are displayed in the terminal.

## 🚨 Detection Logic

An IP address with five or more failed login attempts is classified as:

**HIGH RISK**

IP addresses with fewer failed attempts are classified as:

**MONITOR**

## ▶️ Running the Project

Clone the repository:

```bash
git clone https://github.com/YOUR-USERNAME/python-security-log-analyzer.git
