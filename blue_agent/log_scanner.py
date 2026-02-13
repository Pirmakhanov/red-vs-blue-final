import re

def scan_log(file_path="logs/server.log"):
    suspicious = []
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            if re.search(r"(OR|SELECT|UNION)", line, re.IGNORECASE):
                suspicious.append(line.strip())
    return suspicious

if __name__ == "__main__":
    findings = scan_log()
    print("[BLUE] Обнаружены подозрительные строки:")
    for line in findings:
        print(">>", line)
