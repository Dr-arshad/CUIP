import pandas as pd
import numpy as np
import matplotlib.pyplot as plt
import json
from ipaddress import ip_address, IPv4Address

# Load the dataset
df = pd.read_csv(r"G:\CUIP-DH25\Dataset of CUIP-DH25\merged_data_all_features.csv", low_memory=False)

# Drop empty columns
df.dropna(axis=1, how='all', inplace=True)

# Normalize timestamp if available
if 'connection_timestamp' in df.columns:
    df['datetime'] = pd.to_datetime(df['connection_timestamp'], unit='s', errors='coerce')

# Helper functions
def contains_keywords(text, keywords):
    if pd.isna(text):
        return False
    return any(kw.lower() in str(text).lower() for kw in keywords)

def is_private_ip(ip):
    try:
        return ip_address(ip).is_private
    except:
        return False

# Init attack column
df['detected_attack_type'] = None

# =============================================
# Enhanced Attack Detection Rules (15+ types)
# =============================================

# 1. Brute Force Login Attempts
if 'login_username' in df.columns:
    brute_users = df['login_username'].value_counts()
    brute_force_usernames = brute_users[brute_users > 50].index
    df.loc[df['login_username'].isin(brute_force_usernames), 'detected_attack_type'] = 'Brute Force Login'

# 2. Default Credentials Attempt
if {'login_username', 'login_password'}.issubset(df.columns):
    defaults = ['db', 'anonymous','sa','admin',"b'root",'root', 'user', 'guest', 'administrator']
    default_pwds = ['123', '1234','1qaz2wsx','admin', '123456', 'password', '12345', '123456789']
    df.loc[df['login_username'].isin(defaults) & df['login_password'].isin(default_pwds), 'detected_attack_type'] = 'Default Credentials'

# 3. Suspicious MQTT Client
if 'mqtt_fingerprint_clientid' in df.columns:
    df['mqtt_fingerprint_clientid'] = df['mqtt_fingerprint_clientid'].astype(str)
    suspicious_mqtt = ["b'NSYS'","b'ttClient'",'botnet', 'scan', 'exploit', 'attack', 'malicious']
    df.loc[df['mqtt_fingerprint_clientid'].apply(lambda x: contains_keywords(x, suspicious_mqtt)), 'detected_attack_type'] = 'Suspicious MQTT Client'

# 4. DCERPC Vulnerability Exploit
if 'dcerpcserviceop_vuln' in df.columns:
    df['dcerpcserviceop_vuln'] = df['dcerpcserviceop_vuln'].astype(str)
    df.loc[df['dcerpcserviceop_vuln'].str.contains('vuln|exploit|attack', case=False, na=False), 'detected_attack_type'] = 'DCERPC Vulnerability Exploit'

# 5. Malicious File Detected
if 'virustotalscan_result' in df.columns:
    def count_vt_positives(val):
        try:
            result = json.loads(val)
            return sum(1 for v in result.values() if v)
        except:
            return 0
    df['vt_detections'] = df['virustotalscan_result'].apply(count_vt_positives)
    df.loc[df['vt_detections'] > 2, 'detected_attack_type'] = 'Malicious File Detected'

# 6. SIP Flood/Scan
if 'sip_command_method' in df.columns:
    sip_methods = ['OPTIONS', 'INVITE', 'REGISTER']
    method_counts = df['sip_command_method'].value_counts()
    flood_methods = method_counts[method_counts > 100].index
    df.loc[df['sip_command_method'].isin(flood_methods), 'detected_attack_type'] = 'SIP Flood/Scan'

# 7. SIP User Agent Spoofing
if 'sip_command_user_agent' in df.columns:
    df['sip_command_user_agent'] = df['sip_command_user_agent'].astype(str)
    spoof_keywords = ['friendly', 'sipvicious', 'unknown', 'scanner', 'fuzz']
    df.loc[df['sip_command_user_agent'].apply(lambda x: contains_keywords(x, spoof_keywords)), 'detected_attack_type'] = 'SIP User Agent Spoofing'

# 8. Port Scanning Activity
if {'remote_host', 'remote_port'}.issubset(df.columns):
    port_counts = df.groupby('remote_host')['remote_port'].nunique()
    scanners = port_counts[port_counts > 30].index
    df.loc[df['remote_host'].isin(scanners), 'detected_attack_type'] = 'Port Scanning'

# 9. MSSQL Injection Attempt
if 'mssql_command_cmd' in df.columns:
    df['mssql_command_cmd'] = df['mssql_command_cmd'].astype(str)
    inj_keywords = ['1=1', '--', 'xp_cmdshell', 'union select', 'waitfor delay']
    df.loc[df['mssql_command_cmd'].apply(lambda x: contains_keywords(x, inj_keywords)), 'detected_attack_type'] = 'MSSQL Injection Attempt'

# 10. MSSQL Unauthorized Command
if 'mssql_command_cmd' in df.columns:
    sensitive = ['drop', 'alter', 'shutdown', 'backup', 'restore']
    df.loc[df['mssql_command_cmd'].apply(lambda x: contains_keywords(x, sensitive)), 'detected_attack_type'] = 'MSSQL Unauthorized Command'

# 11. MySQL Reconnaissance
if 'mysql_command_cmd' in df.columns:
    df['mysql_command_cmd'] = df['mysql_command_cmd'].astype(str)
    recon_keywords = ['show', 'select', 'describe', 'information_schema']
    df.loc[df['mysql_command_cmd'].apply(lambda x: contains_keywords(x, recon_keywords)), 'detected_attack_type'] = 'MySQL Reconnaissance'

# 12. Unusual OS Fingerprint
if 'p0f_genre' in df.columns:
    df['p0f_genre'] = df['p0f_genre'].astype(str)
    unusual_os = ['unknown', 'exotic', 'rare', 'modified']
    df.loc[df['p0f_genre'].apply(lambda x: contains_keywords(x, unusual_os)), 'detected_attack_type'] = 'Unusual OS Fingerprint'

# 13. Malware Download Detected
if 'download_md5_hash' in df.columns:
    hash_counts = df['download_md5_hash'].value_counts()
    bad_hashes = hash_counts[hash_counts > 5].index
    df.loc[df['download_md5_hash'].isin(bad_hashes), 'detected_attack_type'] = 'Malware Download Detected'

# 14. Protocol-Transport Mismatch
if {'connection_protocol', 'connection_transport'}.issubset(df.columns):
    df['connection_protocol'] = df['connection_protocol'].astype(str)
    df['connection_transport'] = df['connection_transport'].astype(str)
    mismatches = [
        ('http', 'udp'), 
        ('https', 'udp'),
        ('ftp', 'udp'),
        ('smtp', 'udp')
    ]
    for proto, trans in mismatches:
        df.loc[(df['connection_protocol'] == proto) & (df['connection_transport'] == trans), 'detected_attack_type'] = 'Protocol-Transport Mismatch'

# 15. Uptime Evasion Detected
if 'p0f_uptime' in df.columns:
    df['uptime'] = pd.to_numeric(df['p0f_uptime'], errors='coerce')
    df.loc[df['uptime'] < 120, 'detected_attack_type'] = 'Uptime Evasion Detected'

# 16. SSH Tunneling Detection
if {'remote_port', 'connection_protocol'}.issubset(df.columns):
    df.loc[(df['remote_port'] == 22) & (df['connection_protocol'] != 'ssh'), 'detected_attack_type'] = 'SSH Tunneling Attempt'

# 17. DNS Tunneling Detection
if {'remote_port', 'connection_protocol'}.issubset(df.columns):
    df.loc[(df['remote_port'] == 53) & (df['connection_protocol'].str.contains('http|https', case=False, na=False)), 'detected_attack_type'] = 'DNS Tunneling Attempt'

# 18. Private IP Scanning
if 'remote_host' in df.columns:
    df['is_private_ip'] = df['remote_host'].apply(is_private_ip)
    private_scanners = df[df['is_private_ip']].groupby('remote_host')['remote_port'].nunique()
    internal_scanners = private_scanners[private_scanners > 10].index
    df.loc[df['remote_host'].isin(internal_scanners), 'detected_attack_type'] = 'Internal Network Scanning'

# 19. HTTP Header Injection
if 'http_headers' in df.columns:
    df['http_headers'] = df['http_headers'].astype(str)
    injection_patterns = ['\r\n', '%0d%0a', 'cookie:', 'set-cookie:']
    df.loc[df['http_headers'].apply(lambda x: contains_keywords(x, injection_patterns)), 'detected_attack_type'] = 'HTTP Header Injection'

# 20. Web Shell Activity
if 'http_request_uri' in df.columns:
    df['http_request_uri'] = df['http_request_uri'].astype(str)
    webshell_patterns = ['.php?cmd=', 'exec=', 'shell=', 'cmd=', 'passwd=']
    df.loc[df['http_request_uri'].apply(lambda x: contains_keywords(x, webshell_patterns)), 'detected_attack_type'] = 'Web Shell Activity'

# Save the dataset
output_path = "G:/CUIP-DH25/detected_attacks_output_V3.csv"
df.to_csv(output_path, index=False)
print(f"[✓] Detection complete. Output saved to: {output_path}")

# =============================================
# Enhanced Visualization
# =============================================

# Get attack counts and filter rare ones
attack_counts = df['detected_attack_type'].value_counts().sort_values(ascending=True)
attack_counts = attack_counts[attack_counts > 0]  # Only show attacks that were actually detected

# Create colorful visualization
plt.figure(figsize=(14, 10))
colors = plt.cm.tab20c(np.linspace(0, 1, len(attack_counts)))

ax = attack_counts.plot(kind='barh', color=colors)
plt.title('Detected Attack Types Summary', fontsize=16, pad=20)
plt.xlabel('Number of Events', fontsize=12)
plt.ylabel('Attack Type', fontsize=12)
plt.grid(axis='x', linestyle='--', alpha=0.7)

# Add value labels
for i, v in enumerate(attack_counts):
    ax.text(v + 3, i - 0.1, str(v), color='black', fontsize=10)

plt.tight_layout()

# Save the visualization
plot_path = "G:/CUIP-DH25/attack_types_visualization.png"
plt.savefig(plot_path, dpi=300, bbox_inches='tight')
print(f"[✓] Attack visualization saved to: {plot_path}")
plt.show()

# Save summary statistics
summary_df = attack_counts.reset_index()
summary_df.columns = ['Attack_Type', 'Count']
summary_df['Percentage'] = (summary_df['Count'] / summary_df['Count'].sum()) * 100

summary_output_path = r"G:\CUIP-DH25\Dataset of CUIP-DH25\attack_type_summary_V3.csv"
summary_df.to_csv(summary_output_path, index=False)
print(f"[✓] Attack summary saved to: {summary_output_path}")

print("\nAttack Detection Summary:")
print("=" * 50)
print(f"Total records analyzed: {len(df)}")
print(f"Records with detected attacks: {df['detected_attack_type'].notna().sum()}")
print(f"Percentage with attacks: {(df['detected_attack_type'].notna().sum()/len(df)*100):.2f}%")
print(f"Unique attack types detected: {len(attack_counts)}")
print("=" * 50)