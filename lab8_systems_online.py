import subprocess
import concurrent.futures

BASE_IP = "10.0.8."
START_HOST = 1
END_HOST = 55
TIMEOUT_MS = 300

def ping_ip(host_id):
    ip = f"{BASE_IP}{host_id}"
    # Windows ke liye ping parameters (-n 1 count, -w timeout in ms)
    cmd = ["ping", "-n", "1", "-w", str(TIMEOUT_MS), ip]
    
    res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    if res.returncode == 0:
        return ip
    return None

def main():
    print(f"Scanning {BASE_IP}{START_HOST} to {BASE_IP}{END_HOST}...\n")
    
    online_hosts = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=30) as executor:
        results = executor.map(ping_ip, range(START_HOST, END_HOST + 1))
        
        for ip in results:
            if ip:
                online_hosts.append(ip)
                print(f"[ONLINE] {ip}")

    print("\n-------------------------")
    print(f"Total Online Systems: {len(online_hosts)}")

if __name__ == "__main__":
    main()
