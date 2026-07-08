## Security Log Analyzer

**Overview:**

The Security Log Analyzer program is a Python-based log processing script created entirely by me. The program itself parses authentication log data from acceptable log file formats (.txt, .log, & .csv), identifies successful and failed login attempts, designates risk levels for users depending on login attempts, and generates CSV reports structuring the data. These generated CSV reports include multiple individual reports structuring data for each individual log and one larger summary report combining data from all processed logs put together.

As a recent InfoSec graduate of the University of South Florida, I developed this project to continue strengthening my Python scripting skills while gaining more hands-on experience with security monitoring and data analysis. I currently plan to keep developing this project by adding new security-focused features which will continue to reinforce my understanding of security principles. Please feel free to leave any comments/questions concerning the program, I am always open to feedback or ideas for improvement. 

**Current Features:**

-	Searches and tracks data within authentication log files.
-	Tracks successful and failed login attempts by user.
-	Designates risk classification to all users based on login attempts. 
-	Generates multiple individual CSV reports structuring data for each processed individual log.
-	Generates a single summary CSV report structuring data for all processed logs put together. 
-	Utilizes Pandas for data analysis.
-	Supports three different log file formats (.txt, .log, & .csv).
-	Includes 9 sample logs representing each acceptable log format used for testing.

**Planned Features:**

-	Support for additional log file formats. 
-	More sophisticated log analysis (e.g. timestamp analysis).
-	Comprehensive threat score calculation.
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
3.  Add your own log files or add one or more of the provided sample logs into the "logs" folder.

4.	Install dependencies:
```bash
pip install pandas
```
5.	Run the script:
```bash
python analyzer.py
```
6.	Review the results in the reports/individual & reports/summary folders.


**Contact:**

LinkedIn: https://www.linkedin.com/in/liam-cunningham11/
