import re
import argparse
import csv
from collections import defaultdict

def extract_ip(line):
    match = re.match(r"(\d+\.\d+\.\d+\.\d+)", line)
    return match.group(1) if match else None

def is_failed_login(line):
    return "POST /login" in line and "401" in line

def analyze_logs(file_path):
    ip_count = defaultdict(int)
    failed_logins = defaultdict(int)

    with open(file_path, "r") as f:
        for line in f:
            ip = extract_ip(line)
            if ip:
                ip_count[ip] += 1
                if is_failed_login(line):
                    failed_logins[ip] += 1

    return ip_count, failed_logins

def compute_risk(ip_count, failed_logins):
    risk_scores = {}
    for ip in ip_count:
        score = ip_count[ip] + failed_logins[ip]*2
        risk_scores[ip] = score
    return risk_scores

def detect_suspicious(risk_scores, threshold):
    return [ip for ip, score in risk_scores.items() if score >= threshold]

def export_csv(risk_scores, filename="report.csv"):
    with open(filename, "w", newline="") as csvfile:
        writer = csv.writer(csvfile)
        writer.writerow(["IP", "Risk Score"])
        for ip, score in risk_scores.items():
            writer.writerow([ip, score])

def print_report(risk_scores, suspicious_ips):
    print("\n=== RAPPORT CYBER ===\n")
    for ip, score in sorted(risk_scores.items(), key=lambda x: x[1], reverse=True):
        print(f"{ip} -> score: {score}")
    print("\nIPs suspectes :")
    for ip in suspicious_ips:
        print(f"[!] {ip}")

def main():
    parser = argparse.ArgumentParser(description="Log Analyzer Cyber")
    parser.add_argument("--file", required=True, help="Fichier de logs")
    parser.add_argument("--threshold", type=int, default=5, help="Seuil de détection")
    args = parser.parse_args()

    ip_count, failed_logins = analyze_logs(args.file)
    risk_scores = compute_risk(ip_count, failed_logins)
    suspicious_ips = detect_suspicious(risk_scores, args.threshold)

    print_report(risk_scores, suspicious_ips)
    export_csv(risk_scores)

if __name__ == "__main__":
    main()