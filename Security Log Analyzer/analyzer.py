from collections import defaultdict
def load_logs(logs):
    with open(logs, "r") as file:
        return file.readlines()

def analyze_logs(logs):
    failed_attempts = defaultdict(int)
    success_logins = defaultdict(int)

    for line in logs:
        parts = line.strip().split()

        if len(parts) < 3:
            continue

        ip = parts[0]
        status = parts[1] + " " + parts[2]

        print(f"IP: {ip}, Status: {status}")  # Debug

        if status == "LOGIN FAILED":
            failed_attempts[ip] += 1
        elif status == "LOGIN SUCCESS":
            success_logins[ip] += 1

    return failed_attempts, success_logins

def generate_report(failed, success, threats):
    with open("report.txt", "w") as report:
        report.write(" SECURITY LOG ANALYSIS REPORT \n\n")

        report.write("FAILED LOGIN ATTEMPTS:\n")
        for ip, count in failed.items():
            report.write(f"{ip} -> {count} failed attempts\n")

        report.write("\nSUCCESSFUL LOGINS:\n")
        for ip, count in success.items():
            report.write(f"{ip} -> {count} successful logins\n")

        report.write("\nSUSPICIOUS ACTIVITY:\n")
        if threats:
            for ip, count in threats:
                report.write(f"{ip} -> {count} FAILED attempts (ALERT)\n")
        else:
            report.write("No suspicious activity detected.\n")

    print("Report generated: report.txt")
    print("Failed:", failed)
    print("Success:", success)
    print("Threats:", threats)

def detect_threats(failed_attempts, threshold=3):
    suspicious_ips = []

    for ip, count in failed_attempts.items():
        if count >= threshold:
            suspicious_ips.append((ip, count))

    return suspicious_ips

if __name__ == "__main__":
    logs = load_logs(r"C:\Users\ruksh\Desktop\Security Log Analyzer\logs.txt")
    print(logs)
    failed, success = analyze_logs(logs)
    threats = detect_threats (failed)

    generate_report(failed, success, threats)