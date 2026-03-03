# ENPM634 Custom NSE Scripts

Three custom Nmap Scripting Engine (NSE) scripts written in Lua for 
active reconnaissance as part of ENPM634 Homework 2.

## Scripts

### 1. ftp-anon-checker.nse
Checks if FTP allows anonymous login, navigates to /pub, 
retrieves README.txt and extracts any hidden flag.

**Usage:**
nmap --script ./ftp-anon-checker.nse -p 21 <target>

### 2. smtp-user-enum.nse
Enumerates valid SMTP users using the VRFY command against 
common usernames and extracts any flag from responses.

**Usage:**
nmap --script ./smtp-user-enum.nse -p 25 <target>

### 3. ssl-cert-extractor.nse
Retrieves SSL/TLS certificate, extracts all subject fields 
(CN, O, OU, etc.) and finds hidden flags in the CN field.

**Usage:**
nmap --script ./ssl-cert-extractor.nse -p 443 <target>

