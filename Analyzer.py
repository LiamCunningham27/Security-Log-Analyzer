import csv
import pandas as pd

with open("logs/sample_log.txt", "r") as file:
    lines = file.readlines()

failedUsers = {}
allUsers = {}

successAm = 0
failureAm = 0

for line in lines:

    user = line.split("user=")[1].strip()
    if user not in allUsers:
        allUsers[user] = 0

    if "SUCCESS" in line:
        successAm += 1

    if "FAILED" in line:
        failureAm += 1
        user = line.split("user=")[1].strip()

        if user not in failedUsers:
            failedUsers[user] = 0
        failedUsers[user] += 1


print("Successful Log-ins:", successAm)
print("Failed Log-ins:", failureAm)
print(failedUsers)

with open("reports/syslog.csv", "w", newline="") as file:
    writer = csv.writer(file)

    writer.writerow(["Username", "Failed Attempts", "Standing"])

    for user in allUsers:
        failNum = failedUsers.get(user, 0)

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

df = pd.read_csv("reports/syslog.csv")

print("\nAnalyzer Report:")
print(df)

sortedData = df.sort_values(
    by="Failed Attempts",
    ascending=False
)

print("\nFailed Attempts:")
print(sortedData)

criticalUsers = df[df["Standing"] == "Critical"]
print("\nCritical Users:")
if criticalUsers.empty:
    print("No Available Entries")
else:
    print(criticalUsers)

highUsers = df[df["Standing"] == "High-Risk"]
print("\nHigh-Risk Users:")
if highUsers.empty:
    print("No Available Entries")
else:
    print(highUsers)

mediumUsers = df[df["Standing"] == "Medium-Risk"]
print("\nMedium-Risk Users:")
if mediumUsers.empty:
    print("No Available Entries")
else:
    print(mediumUsers)

lowUsers = df[df["Standing"] == "Low-Risk"]
print("\nLow-Risk Users:")
if lowUsers.empty:
    print("No Available Entries")
else:
    print(lowUsers)

safeUsers = df[df["Standing"] == "No-Risk"]
print("\nNo-Risk Users:")
if safeUsers.empty:
    print("No Available Entries")
else:
    print(safeUsers)

print("\nAnalyzer Summary:")

print(
    "Critical Users:", len(df[df["Standing"] == "Critical"])
)

print(
    "High-Risk Users:", len(df[df["Standing"] == "High-Risk"])
)

print(
    "Medium-Risk Users:", len(df[df["Standing"] == "Medium-Risk"])
)

print(
    "Low-Risk Users:", len(df[df["Standing"] == "Low-Risk"])
)

print(
    "Safe Users:", len(df[df["Standing"] == "No-Risk"])
)
