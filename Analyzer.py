"""
Analyzer.py

Author: Liam Cunningham

The Security Log Analyzer program is a basic Python authentication log processing script with the ability to
process multiple log files at once (.txt, .log, & .csv) and automatically generate multiple security reports.
These security reports include multiple individual documents analyzing the contents of each processed log
and a larger summary report analyzing the contents of every processed log together while also counting failed
log-in attempts and assigning each user a risk classification. As a recent InfoSec graduate of the University
of South Florida, I created this script as a fun side-project to continue refining my scripting skills and
reinforce key security concepts while working on my personal website and Security+ certification. Please feel
free to message me with any comments or questions concerning this program using the contact link in the README
for this repository as I am always open to feedback.

Note: Please keep in mind that the "Idv" and "Sum" at the end of variable names are stand-ins for
"Individual" and "Summary". This was done to make it clear which variables were used in the creations of
the individual and summary reports and to improve code readability.
"""

# Imported libraries, os used for file management, csv used for report generation, pandas used to sort data.
import os
import csv
import pandas as pd

# Custom "horizontal rule" separator used to separate security reports and organize program output.
hr = "─" * 40

# Designates acceptable log file formats.
logTypes = (".txt", ".log", ".csv")
# Searches the log folder for acceptable documents (.txt, .log, & .csv).
logFiles = [f for f in os.listdir("logs") if f.endswith(logTypes)]

# Terminates program if no acceptable files are found within the log folder.
if not logFiles:
    print("Please add your log files (.txt, .log, and .csv) to the logs folder for analysis.")
    exit()

# Setting up dictionaries to track users across all logs.
allUsersSum = {}
failedUsersSum = {}

# Setting up variables used for tracking success/failure data across all logs.
successSum = 0
failureSum = 0

# Loop which processes each log file independently and generates a report for each.
for fileName in logFiles:
    print()
    print(hr)
    print(f"Analyzing: {fileName}")
    print(hr)
    # Opens and reads log files to parse log-in data.
    with open(os.path.join("logs", fileName), "r") as file:
        lines = file.readlines()

# Setting up dictionaries to track users across each individual log.
    failedUsersIdv = {}
    allUsersIdv = {}

# Setting up variables used for tracking success/failure data across each individual log.
    successIdv = 0
    failureIdv = 0

# Loop which analyzes each log to identify users and track successful/failed log-in attempts.
    for line in lines:

        # Skips any unreadable log entries which do not match the designated format.
        # This prevents the program from breaking due to an unsupported log format.
        if "user=" not in line:
            continue

        # Extracts username from log entries with supported format.
        user = line.split("user=")[1].split()[0]
        if user not in allUsersIdv:
            allUsersIdv[user] = 0

        if user not in allUsersSum:
            allUsersSum[user] = 0

        if "SUCCESS" in line:
            successIdv += 1

        if "FAILED" in line:
            failureIdv += 1
            failedUsersIdv[user] = failedUsersIdv.get(user, 0) + 1
            # Continuously updates the summary failed log-in total while analyzing each log.
            failedUsersSum[user] = failedUsersSum.get(user, 0) + 1

    # Adds the analyzed data from each log file to the total summary statistics.
    successSum += successIdv
    failureSum += failureIdv

    print("Successful Log-ins:", successIdv)
    print("Failed Log-ins:", failureIdv)
    print(failedUsersIdv)

    # Generates a .csv report containing the analyzed data for each processed log file.
    reportFile = os.path.splitext(fileName)[0] + ".csv"

    # Saves each generated individual report to the "individual" folder within the "reports" folder.
    with open(os.path.join("reports", "individual", reportFile), "w", newline="") as file:
        writer = csv.writer(file)

        # Creates data labels within each generated individual report to organize analyzed data.
        writer.writerow(["Username", "Failed Attempts", "Standing"])

        # Loop used for determining each analyzed user's risk classification.
        for user in allUsersIdv:
            failNum = failedUsersIdv.get(user, 0)

            # Designates users with 0 failed log-in attempts as No-Risk users.
            if failNum == 0:
                standing = "No-Risk"

            # Designates users with 1-2 failed log-in attempts as Low-Risk users.
            elif failNum <= 2:
                standing = "Low-Risk"

            # Designates users with 3-4 failed log-in attempts as Medium-Risk users.
            elif failNum <= 4:
                standing = "Medium-Risk"

            # Designates users with 5-6 failed log-in attempts as High-Risk users.
            elif failNum <= 6:
                standing = "High-Risk"

            # Designates users with 7 or more failed log-in attempts as Critical (highly suspicious) users.
            else:
                standing = "Critical"

            # Writes in analyzed data from each log file under each designated data label.
            writer.writerow([user, failNum, standing])

    # Creates a Pandas dataframe for the report to sort individual data and improve output organization.
    pandasIndividual = pd.read_csv(os.path.join("reports", "individual", reportFile))

    # Prints an unsorted report for users in an individual log file, their failed log-in attempts, and
    # current risk classification.
    print("\nAnalyzer Report:")
    print(pandasIndividual)

    sortedIndividual = pandasIndividual.sort_values(by="Failed Attempts", ascending=False)

    # prints a sorted report for users in an individual log file, with users with the most failed log-in
    # attempts appearing at the top of the list.
    print("\nFailed Attempts:")
    print(sortedIndividual)

    # Prints a list of all users within every risk classification along with their failed attempts in the
    # program output (same for all blocks).
    criticalUsers = pandasIndividual[pandasIndividual["Standing"] == "Critical"]
    print("\nCritical Users:")
    if criticalUsers.empty:
        print("No Available Entries")
    else:
        print(criticalUsers)

    highUsers = pandasIndividual[pandasIndividual["Standing"] == "High-Risk"]
    print("\nHigh-Risk Users:")
    if highUsers.empty:
        print("No Available Entries")
    else:
        print(highUsers)

    mediumUsers = pandasIndividual[pandasIndividual["Standing"] == "Medium-Risk"]
    print("\nMedium-Risk Users:")
    if mediumUsers.empty:
        print("No Available Entries")
    else:
        print(mediumUsers)

    lowUsers = pandasIndividual[pandasIndividual["Standing"] == "Low-Risk"]
    print("\nLow-Risk Users:")
    if lowUsers.empty:
        print("No Available Entries")
    else:
        print(lowUsers)

    safeUsers = pandasIndividual[pandasIndividual["Standing"] == "No-Risk"]
    print("\nNo-Risk Users:")
    if safeUsers.empty:
        print("No Available Entries")
    else:
        print(safeUsers)

    # Prints the name of the generated individual .csv report file, so it can be easily located.
    print(f"\nReport Saved As: {reportFile}")

print()
print(hr)
print("Analyzer Summary:")
print(hr)

# Generates a comprehensive .csv summary report combining all data from every analyzed log file.
# Instead of saving to the "individual" folder in "reports", this file saves to the "summary" folder.
summaryFile = os.path.join("reports", "summary", "Summary_Report.csv")

with open(summaryFile, "w", newline="") as file:
    writer = csv.writer(file)

    writer.writerow(["Username", "Failed Attempts", "Standing"])

    # Loop used for determining each analyzed user's risk classification.
    # This is exactly the same as the loop used in the individual report section.
    for user in allUsersSum:
        failNum = failedUsersSum.get(user, 0)

        if failNum == 0:
            standing = "No-Risk"

        elif failNum <= 2:
            standing = "Low-Risk"

        elif failNum <= 4:
            standing = "Medium-Risk"

        elif failNum <= 6:
            standing = "High-Risk"

        else:
            standing = "Critical"

        writer.writerow([user, failNum, standing])

# Creates a Pandas dataframe for the report to sort summary data and improve output organization.
pandasSummary = pd.read_csv(summaryFile)

# Prints an unsorted report for users in all analyzed log files, their failed log-in attempts, and
# current risk classification.
print("\nReport for all users across all log files:")
print(pandasSummary)

sortedSummary = pandasSummary.sort_values(by="Failed Attempts", ascending=False)

# Prints users by risk classification (same as in individual).
criticalUsers = pandasSummary[pandasSummary["Standing"] == "Critical"]
print("\nCritical Users:")
if criticalUsers.empty:
    print("No Available Entries")
else:
    print(criticalUsers)

highUsers = pandasSummary[pandasSummary["Standing"] == "High-Risk"]
print("\nHigh-Risk Users:")
if highUsers.empty:
    print("No Available Entries")
else:
    print(highUsers)

mediumUsers = pandasSummary[pandasSummary["Standing"] == "Medium-Risk"]
print("\nMedium-Risk Users:")
if mediumUsers.empty:
    print("No Available Entries")
else:
    print(mediumUsers)

lowUsers = pandasSummary[pandasSummary["Standing"] == "Low-Risk"]
print("\nLow-Risk Users:")
if lowUsers.empty:
    print("No Available Entries")
else:
    print(lowUsers)

safeUsers = pandasSummary[pandasSummary["Standing"] == "No-Risk"]
print("\nNo-Risk Users:")
if safeUsers.empty:
    print("No Available Entries")
else:
    print(safeUsers)

# prints a sorted report for users in all analyzed log files, with users with the most failed log-in
# attempts appearing at the top of the list.
print()
print(hr)
print("Sorted Summary:")
print(hr)
print(sortedSummary)

# Prints overall summary statistics collected from all analyzed log files.
print()
print(hr)
print("Summary Totals:")
print(hr)
print("Total Log Files Analyzed", len(logFiles))
print("Total Users Analyzed:", len(allUsersSum))
print("Total Successful Attempts:", successSum)
print("Total Failed Attempts:", failureSum)

print("\nFull Report Saved To Reports Folder")
