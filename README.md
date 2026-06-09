## Security Log Analyzer

**Overview:**

The Security Log Analyzer program is a basic log processing script created by me entirely using Python. The program itself parses authentication log data, identifies successful and failed login attempts, designates risk levels for users depending on login attempts, and generates CSV reports structuring the data.

As a recent InfoSec graduate of the University of South Florida, I developed this project to continue strengthening my Python scripting skills while gaining more hands-on experience with security monitoring and data analysis. I currently plan to keep developing this project by adding new security-focused features which will continue to reinforce my understanding of security principles. Please feel free to leave any comments/questions concerning the program, I am always open to feedback or ideas for improvement. 

**Current Features:**

-	Searches and breaks down data within authentication log files.
-	Tracks successful and failed login attempts by user.
-	Designates risk classification to all users based on login attempts. 
-	Generates a CSV (Excel) report structuring data. 
-	Utilizes Pandas for data analysis.
-	Sample authentication log.

**Planned Features:**

-	Support for additional log file formats. 
-	More sophisticated log analysis (e.g. timestamp analysis).
-	Brute Force attack detection.
-	Suspicious activity alerting & failed login flagging feature. 
-	Graph visualization for analyzed data.
-	Exportable PDF reports.

**How to Run:**

1.	Clone the repository:
```bash
git clone https://github.com/LiamCunningham27/Security-Log-Analyzer.git
```
2.  Access project directory:
```bash
cd Security-Log-Analyzer
```
3.	Install dependencies:
```bash
pip install pandas
```
4.	Run the script:
```bash
python analyzer.py
```
5.	Review the results in: reports/syslog.csv

**Contact:**

LinkedIn: https://www.linkedin.com/in/liam-cunningham11/
