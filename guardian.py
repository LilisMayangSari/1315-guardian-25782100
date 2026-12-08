import csv
import os
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import yaml
from netmiko import ConnectHandler

PLAYBOOK = "deploy_golden.yaml"
INVENTORY_FILE = "inventory.yaml"
POLICY_FILE = "desired_state.yaml"



def load_policy():
    with open(POLICY_FILE, "r") as f:
        return yaml.safe_load(f)



def load_devices():
    with open(INVENTORY_FILE, "r") as f:
        inv = yaml.safe_load(f)
    base_vars = inv.get("all", {}).get("vars", {})
    devices = []
    for role, group in inv.get("all", {}).get("children", {}).items():
        for name, host_vars in group.get("hosts", {}).items():
            devices.append({
                "name": name,
                "role": role,
                "netmiko": {
                    "device_type": "cisco_ios",
                    "host": host_vars["ansible_host"],
                    "username": base_vars["ansible_user"],
                    "password": str(base_vars["ansible_password"]),
                    "secret": str(base_vars.get("ansible_become_password", base_vars["ansible_password"])),
                    "timeout": 10,
                }
            })
    return devices



def check_hostname(conn, dev_name, xyz):
    expected = f"{dev_name}-{xyz}"
    prompt = conn.find_prompt().strip()
    actual_host = prompt.rstrip("#>")
    if actual_host == expected:
        return ("GS-01", "hostname", expected, actual_host, "COMPLIANT")
    return ("GS-01", "hostname", expected, f"renamed to {actual_host}", "DRIFT")



def check_syslog(conn, syslog_ip):
    expected = f"logging host {syslog_ip}"
    out = conn.send_command("show running-config | include logging host")
    if expected in out:
        return ("GS-02", "syslog", expected, "present", "COMPLIANT")
    return ("GS-02", "syslog", expected, "missing", "DRIFT")



def check_loopback(conn, lo_policy):
    lo_name = lo_policy["name"]
    exp_ip = lo_policy["ip"]
    exp_desc = lo_policy["description"]
    expected = f"up + {exp_ip} + {exp_desc}"


    out = conn.send_command(f"show running-config interface {lo_name}")
    if "Invalid input" in out or not out.strip():
        return ("GS-03", lo_name, expected, "missing", "DRIFT")

    reasons = []
    if "shutdown" in out:
        reasons.append("shutdown")
    if f"ip address {exp_ip}" not in out:
        reasons.append("wrong/missing IP")
    if f"description {exp_desc}" not in out:
        reasons.append("wrong/missing description")

    if not reasons:
        return ("GS-03", lo_name, expected, "OK", "COMPLIANT")
    return ("GS-03", lo_name, expected, ", ".join(reasons), "DRIFT")




def check_vlan(conn, vlan_policy):
    vid = str(vlan_policy["id"])
    vname = vlan_policy["name"]
    out = conn.send_command(f"show vlan id {vid}")

    if "not found" in out.lower() or "invalid" in out.lower():
        return ("GS-04", f"VLAN {vid}", vname, "missing", "DRIFT")

    for line in out.splitlines():
        parts = line.split()
        if parts and parts[0] == vid:
            actual_name = parts[1] if len(parts) > 1 else "unknown"
            if actual_name == vname:
                return ("GS-04", f"VLAN {vid}", vname, actual_name, "COMPLIANT")
            return ("GS-04", f"VLAN {vid}", vname, f"renamed to {actual_name}", "DRIFT")


    return ("GS-04", f"VLAN {vid}", vname, "missing", "DRIFT")



def poll_device(dev, policy):
    xyz = str(policy["npm_xyz"])
    syslog_ip = policy["syslog_server"]
    checks = []

    try:
        with ConnectHandler(**dev["netmiko"]) as conn:
            conn.enable()
            checks.append(check_hostname(conn, dev["name"], xyz))
            checks.append(check_syslog(conn, syslog_ip))
            if dev["role"] == "routers":
                checks.append(check_loopback(conn, policy["router_policy"]["loopback"]))
            else:
                checks.append(check_vlan(conn, policy["switch_policy"]["critical_vlan"]))
        return dev["name"], checks, None

    except Exception as e:
        return dev["name"], [], str(e)



def poll_all(devices, policy, max_workers=7):
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        futures = [pool.submit(poll_device, d, policy) for d in devices]
        return [f.result() for f in futures]



def main():
    policy = load_policy()
    devices = load_devices()
    xyz = str(policy["npm_xyz"])
    interval = policy["guardian"]["poll_interval"]
    csv_file = f"monitoring_log_{xyz}.csv"


    dev_names = ", ".join(d["name"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {dev_names} every {interval}s")

    file_exists = os.path.isfile(csv_file)
    with open(csv_file, "a", newline="") as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow(["timestamp", "cycle", "device", "code", "item", "expected", "actual", "status", "action"])

    cycle = 0
    try:
        while True:
            cycle += 1
            now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{now_str}] === cycle {cycle} ===")

            t0 = time.time()
            results = poll_all(devices, policy, max_workers=7)
            elapsed = time.time() - t0

            rows = []
            for dev_name, checks, err in results:
                if err:
                    print(f"[UNREACHABLE] {dev_name}: {err}")
                    rows.append([now_str, cycle, dev_name, "CONN", "ssh", "reachable", "UNREACHABLE", "UNREACHABLE", "NONE"])
                else:
                    for code, item, expected, actual, status in checks:
                        if status == "COMPLIANT":
                            print(f"[OK]    {dev_name:<5} {code} {item}")
                        else:
                            print(f"[DRIFT] {dev_name:<5} {code} {item}: expected {expected}, actual {actual}")
                        rows.append([now_str, cycle, dev_name, code, item, expected, actual, status, "NONE"])

            with open(csv_file, "a", newline="") as f:
                csv.writer(f).writerows(rows)

            print(f"polled {len(devices)} devices in {elapsed:.1f}s")
            time.sleep(interval)
    except KeyboardInterrupt:
        print("\n[GUARDIAN] stopped by user.")



if __name__ == "__main__":
    main()

