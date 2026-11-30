# Holberton School — Cybersecurity Specialization

This repository contains my work for the **Holberton School Cybersecurity specialization**: scripts, configuration files, captured flags and personal learning notes for every project.

The program goes from Linux and network fundamentals to offensive security (pentest, web exploitation, privilege escalation, Active Directory), defensive security (SOC, forensics, threat hunting), cloud and AI security. It is organized in **19 modules over 3 trimesters**, each module ending with a capstone project.

---

## Program overview

### Trimester 1 — Foundations

| Module | Theme | Key topics | Folder |
| :-: | :--- | :--- | :--- |
| **M1** | Linux Security | Linux CLI, filesystem, permissions, users & groups, processes, logs, Bash automation, OS hardening | [linux_security](./linux_security) |
| **M2** | Network Security | OSI & TCP/IP, subnetting, routing, DNS/DHCP/VLANs, packet capture (Wireshark), traffic analysis, firewalls, VPNs, proxies, TLS | *upcoming* |
| **M3** | Security Concepts | CIA triad, AAA, access control models (RBAC, MAC, DAC), threat landscape, risk management, defensive controls, logging & monitoring, incident response | *upcoming* |
| **M4** | Python for Security | Python CLI tools, log parsing, sockets, recon & scanning automation, port scanner, sniffer | *upcoming* |
| **M5** | Vulnerability Management & Hardening | Misconfigurations & CVEs, patch management, Linux hardening, password policies, container security (Docker) | *upcoming* |

### Trimester 2 — Offensive Security

| Module | Theme | Key topics | Folder |
| :-: | :--- | :--- | :--- |
| **M6** | Pentest Methodology | Legal framework, rules of engagement, scoping, threat modeling (STRIDE, PASTA, MITRE), PTES, reporting, CVSS | *upcoming* |
| **M7** | OSINT & Reconnaissance | OSINT, metadata & email harvesting, subdomain & DNS enumeration, Shodan, Censys, recon automation | *upcoming* |
| **M8** | Enumeration & Scanning | Active vs passive recon, tech-stack fingerprinting, advanced Nmap, banner grabbing, SMB / SNMP / LDAP enumeration | *upcoming* |
| **M9** | Vulnerability Assessment & Web Security | NSE scripting, Nikto, OpenVAS, Nessus, manual assessment, Burp Suite, OWASP Top 10 (access control, auth, XSS, insecure design) | *upcoming* |
| **M10** | Web Exploitation & Exploitation Basics | SQL injection, crypto failures, misconfigurations, SSRF, reverse/bind shells, public exploits, Metasploit | *upcoming* |

### Trimester 3 — Advanced Offensive, Defensive & Cloud

| Module | Theme | Key topics | Folder |
| :-: | :--- | :--- | :--- |
| **M11** | Password Attacks & Privilege Escalation | Online/offline password attacks, wordlists, Linux & Windows privesc, exploit chaining | *upcoming* |
| **M12** | Privilege Escalation & Active Directory | SUID/SGID, capabilities, cron jobs, sudo misconfig, kernel exploits, token impersonation, AD fundamentals, Kerberoasting, Pass-the-Hash | *upcoming* |
| **M13** | SOC & Blue Team | SOC operations, SIEM (ELK, Splunk, Sentinel), EDR (Wazuh, Velociraptor), memory forensics, threat hunting (MITRE ATT&CK), email security | *upcoming* |
| **M14** | AI Security | LLM security, AI agents, prompt injection, AI Act compliance, AI governance, AI in the SOC | *upcoming* |
| **M15** | Active Directory Attacks | BloodHound, SMB relay, NTLM abuse, certificate services, lateral movement, ticket forgery, forest trusts | *upcoming* |
| **M16** | Cloud Security | Shared responsibility model, IAM, storage exposure, cloud networking, serverless & Kubernetes security, cloud pentesting | *upcoming* |
| **M17** | Advanced Web Exploitation | API & JWT attacks, advanced SQLi, WAF bypass, SSTI, race conditions, SSRF to RCE, deserialization | *upcoming* |
| **M18** | Exploit Development | Buffer overflows (32-bit), EIP control, bad characters, shellcode, SEH exploitation | *upcoming* |
| **M19** | Post-Exploitation | Pivoting, tunneling, proxying, data exfiltration, final engagement capstone | *upcoming* |

---

## Repository structure

```
holbertonschool-cybersecurity/
├── README.md                 # This file: program overview
└── <module_folder>/          # One folder per module
    ├── README.md             # Module summary: projects, environment, workflow
    └── <MxPP_project>/       # One folder per project (e.g. 1x00 = module 1, project 00)
        ├── README.md         # Project tasks
        ├── scripts / configs # Source code
        ├── N-flag.txt        # Flags captured on the lab targets
        └── learning_Mx_Py.md # Learning notes (in French)
```

## Environment

- **Workstation:** Kali Linux virtual machine
- **Targets:** Holberton lab machines, reached through VPN and SSH key authentication
- **Workflow:** scripts written and tested locally, deployed with `scp`, executed remotely with `ssh`, then versioned with Git

Each module README details the specific lab setup and rules of its projects.
