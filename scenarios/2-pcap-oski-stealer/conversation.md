# Sherlog ask: run `20261205T163436Z-c655fa`

## 1. The user's request

> We think one of our Windows machines got infected. LAN is 192.168.1.0/24, domain spoonwatch.net, domain controller 192.168.1.9 (SPOONWATCH-DC). From this pcap, write an incident report: executive summary (when, who, what), the infected host's details (hostname, IP address, MAC address, Windows user account name), and the indicators of compromise (IP addresses, domains, URLs).

Files given:

- `input/2-pcap-oski-stealer/capture.pcap` (4,722,992 bytes, pcap)

## 2. What each file is (identify, before the directive is used)

- `capture.pcap` → **capture.pcap**: libpcap packet capture (v2.4, Ethernet, microsecond timestamps) of a Windows domain-joined network (confidence 0.99, after checks 0.99)

## 4. Index built from the files

| table | rows | produced by |
|---|---:|---|
| `suricata_alerts` | 19 | view over suricata_eve: alerts only |
| `suricata_eve` | 578 | Suricata eve.json (ET Open rules): all events |
| `zeek_conn` | 166 | Zeek conn.log |
| `zeek_dce_rpc` | 65 | Zeek dce_rpc.log |
| `zeek_dhcp` | 1 | Zeek dhcp.log |
| `zeek_dns` | 80 | Zeek dns.log |
| `zeek_files` | 18 | Zeek files.log |
| `zeek_http` | 16 | Zeek http.log |
| `zeek_kerberos` | 42 | Zeek kerberos.log |
| `zeek_ldap` | 21 | Zeek ldap.log |
| `zeek_ldap_search` | 45 | Zeek ldap_search.log |
| `zeek_ntlm` | 3 | Zeek ntlm.log |
| `zeek_ocsp` | 5 | Zeek ocsp.log |
| `zeek_pe` | 8 | Zeek pe.log |
| `zeek_smb_files` | 8 | Zeek smb_files.log |
| `zeek_smb_mapping` | 6 | Zeek smb_mapping.log |
| `zeek_ssl` | 24 | Zeek ssl.log |
| `zeek_weird` | 4 | Zeek weird.log |
| `zeek_x509` | 17 | Zeek x509.log |

Tools: zeek_image=`zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366`, suricata_image=`jasonish/suricata@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3`, suricata_rules_sha256=`1fb66953efe69d34069f8164d75cd80649516cb9313b0b0750c3fd77f72319c6`, hayabusa_binary=`.tools/hayabusa/hayabusa-4.4.0-lin-x64-musl`, hayabusa_sha256=`71d513347c53ac21a84285a6de31e6a8dc6779ec326ac7835299e2c953b5e2ae`

## 5. Agent steps (sonnet)

### Step 1: sql

**Thought:** Start with Suricata alerts to identify the malicious activity and affected host.

```sql
SELECT signature, src_ip, dest_ip, dest_port, count(*) n, min(timestamp) first, max(timestamp) last FROM suricata_alerts GROUP BY ALL ORDER BY first
```

Result (exactly as the agent saw it):

```
signature | src_ip | dest_ip | dest_port | n | first | last
ET INFO NTLM Session Setup Request - Negotiate | 192.168.1.216 | 192.168.1.2 | 445 | 1 | 2022-01-07 16:04:51.756669+00:00 | 2022-01-07 16:04:51.756669+00:00
ET INFO NTLMv1 Session Setup Response - Challenge | 192.168.1.2 | 192.168.1.216 | 49716 | 1 | 2022-01-07 16:04:51.757182+00:00 | 2022-01-07 16:04:51.757182+00:00
ET INFO NTLM Session Setup Request - Auth | 192.168.1.216 | 192.168.1.2 | 445 | 1 | 2022-01-07 16:04:51.757908+00:00 | 2022-01-07 16:04:51.757908+00:00
ET MALWARE Vidar/Arkei/Megumin/Oski Stealer HTTP POST Pattern | 192.168.1.216 | 2.56.57.108 | 80 | 9 | 2022-01-07 16:07:32.344498+00:00 | 2022-01-07 16:07:35.954561+00:00
ET HUNTING SUSPICIOUS Dotted Quad Host MZ Response | 2.56.57.108 | 192.168.1.216 | 49738 | 3 | 2022-01-07 16:07:32.605261+00:00 | 2022-01-07 16:07:33.589437+00:00
ET INFO PE EXE or DLL Windows file download HTTP | 2.56.57.108 | 192.168.1.216 | 49738 | 1 | 2022-01-07 16:07:32.605261+00:00 | 2022-01-07 16:07:32.605261+00:00
ET HUNTING Suspicious Zipped Filename in Outbound POST Request (Chrome_Default.txt) | 192.168.1.216 | 2.56.57.108 | 80 | 1 | 2022-01-07 16:07:35.956770+00:00 | 2022-01-07 16:07:35.956770+00:00
SURICATA Applayer Detect protocol only one direction | 192.168.1.216 | 192.168.1.2 | 139 | 2 | 2022-01-07 16:16:09.962018+00:00 | 2022-01-07 16:16:39.979554+00:00
[8 row(s) shown]
```

### Step 2: sql

**Thought:** Identify the host: DHCP, Kerberos clients, and NTLM for hostname, MAC and user.

```sql
SELECT 'dhcp' k, client_addr || ' / ' || coalesce(assigned_addr,'') a, mac b, host_name c, coalesce(client_fqdn,'') || ' ' || coalesce(domain,'') d FROM zeek_dhcp UNION ALL SELECT DISTINCT 'krb', id_orig_h, client, service, CAST(success AS VARCHAR) FROM zeek_kerberos UNION ALL SELECT DISTINCT 'ntlm', id_orig_h || '>' || id_resp_h, username, hostname, domainname FROM zeek_ntlm
```

Result (exactly as the agent saw it):

```
k | a | b | c | d
dhcp | 192.168.1.216 / 192.168.1.216 | 9c:5c:8e:32:58:f9 | DESKTOP-GXMYNO2 | DESKTOP-GXMYNO2.spoonwatch.net localdomain
krb | 192.168.1.216 | steve.smith/SPOONWATCH.NET | LDAP/SPOONWATCH-DC.spoonwatch.net/spoonwatch.net | true
krb | 192.168.1.216 | /SPOONWATCH.NET | LDAP/SPOONWATCH-DC.spoonwatch.net/spoonwatch.net | true
krb | 192.168.1.216 | desktop-gxmyno2$/SPOONWATCH.NET | krbtgt/SPOONWATCH.NET | false
krb | 192.168.1.216 | desktop-gxmyno2$/SPOONWATCH.NET | krbtgt/SPOONWATCH.NET | true
krb | 192.168.1.216 | DESKTOP-GXMYNO2$/SPOONWATCH.NET | LDAP/SPOONWATCH-DC.spoonwatch.net/spoonwatch.net | true
krb | 192.168.1.216 | DESKTOP-GXMYNO2$/SPOONWATCH.NET | ldap/spoonwatch-dc.spoonwatch.net/spoonwatch.net | true
krb | 192.168.1.216 | /SPOONWATCH.NET | ldap/spoonwatch-dc.spoonwatch.net/spoonwatch.net | true
krb | 192.168.1.216 | steve.smith/SPOONWATCH.NET | cifs/SPOONWATCH-DC | true
krb | 192.168.1.216 | steve.smith/SPOONWATCH.NET | krbtgt/SPOONWATCH.NET | true
krb | 192.168.1.216 | DESKTOP-GXMYNO2$/SPOONWATCH.NET | LDAP/SPOONWATCH-DC.spoonwatch.net | true
krb | 192.168.1.216 | DESKTOP-GXMYNO2$/SPOONWATCH.NET | desktop-gxmyno2$ | true
krb | 192.168.1.216 | steve.smith/SPOONWATCH | krbtgt/SPOONWATCH | false
krb | 192.168.1.216 | steve.smith/SPOONWATCH | krbtgt/SPOONWATCH.NET | true
krb | 192.168.1.216 | desktop-gxmyno2$/spoonwatch.net | krbtgt/spoonwatch.net | false
krb | 192.168.1.216 | /SPOONWATCH.NET | LDAP/SPOONWATCH-DC.spoonwatch.net | true
krb | 192.168.1.216 | steve.smith/SPOONWATCH.NET | host/desktop-gxmyno2.spoonwatch.net | true
krb | 192.168.1.216 | desktop-gxmyno2$/spoonwatch.net | krbtgt/SPOONWATCH.NET | true
krb | 192.168.1.216 | DESKTOP-GXMYNO2$/SPOONWATCH.NET | cifs/SPOONWATCH-DC.spoonwatch.net | true
krb | 192.168.1.216 | /SPOONWATCH.NET | cifs/SPOONWATCH-DC.spoonwatch.net | true
krb | 192.168.1.216 | DESKTOP-GXMYNO2$/SPOONWATCH.NET | DESKTOP-GXMYNO2$ | true
krb | 192.168.1.216 | NULL | cifs/SPOONWATCH.NET | false
krb | 192.168.1.216 | /SPOONWATCH.NET | cifs/SPOONWATCH-DC | true
krb | 192.168.1.216 | DESKTOP-GXMYNO2$/SPOONWATCH.NET | krbtgt/SPOONWATCH.NET | true
krb | 192.168.1.216 | DESKTOP-GXMYNO2$/SPOONWATCH.NET | cifs/SPOONWATCH-DC.spoonwatch.net/spoonwatch.net | true
krb | 192.168.1.216 | DESKTOP-GXMYNO2$/SPOONWATCH.NET | krbtgt/SPOONWATCH.NET | false
ntlm | 192.168.1.216>192.168.1.2 | steve.smith | DESKTOP-GXMYNO2 | SPOONWATCH
ntlm | 192.168.1.216>192.168.1.2 | NULL | DESKTOP-GXMYNO2 | NULL
[28 row(s) shown]
```

### Step 3: sql

**Thought:** Host identity is established. Now review HTTP, DNS and TLS traffic to find IOCs and the infection chain.

```sql
SELECT strftime(ts_utc AT TIME ZONE 'UTC','%H:%M:%S') t, id_orig_h, id_resp_h, method, host, uri, status_code sc, request_body_len req, response_body_len resp, resp_mime_types, orig_filenames, user_agent FROM zeek_http ORDER BY ts
```

Result (exactly as the agent saw it):

```
t | id_orig_h | id_resp_h | method | host | uri | sc | req | resp | resp_mime_types | orig_filenames | user_agent
16:07:32 | 192.168.1.216 | 2.56.57.108 | POST | 2.56.57.108 | /osk//6.jpg | 200 | 25 | 144848 | ['application/x-dosexec'] | NULL | NULL
16:07:32 | 192.168.1.216 | 2.56.57.108 | POST | 2.56.57.108 | /osk//1.jpg | 200 | 25 | 645592 | ['application/x-dosexec'] | NULL | NULL
16:07:33 | 192.168.1.216 | 2.56.57.108 | POST | 2.56.57.108 | /osk//2.jpg | 200 | 25 | 334288 | ['application/x-dosexec'] | NULL | NULL
16:07:33 | 192.168.1.216 | 2.56.57.108 | POST | 2.56.57.108 | /osk//3.jpg | 200 | 25 | 137168 | ['application/x-dosexec'] | NULL | NULL
16:07:33 | 192.168.1.216 | 2.56.57.108 | POST | 2.56.57.108 | /osk//4.jpg | 200 | 25 | 440120 | ['application/x-dosexec'] | NULL | NULL
16:07:34 | 192.168.1.216 | 2.56.57.108 | POST | 2.56.57.108 | /osk//5.jpg | 200 | 25 | 1246160 | ['application/x-dosexec'] | NULL | NULL
16:07:34 | 192.168.1.216 | 2.56.57.108 | POST | 2.56.57.108 | /osk//7.jpg | 200 | 25 | 83784 | ['application/x-dosexec'] | NULL | NULL
16:07:35 | 192.168.1.216 | 2.56.57.108 | POST | 2.56.57.108 | /osk//main.php | 200 | 25 | 0 | NULL | NULL | NULL
16:07:35 | 192.168.1.216 | 2.56.57.108 | POST | 2.56.57.108 | /osk/ | 200 | 379629 | 0 | NULL | ['_5861695120.zip'] | NULL
16:14:18 | 192.168.1.216 | 23.38.189.225 | GET | download.windowsupdate.com | /c/msdownload/update/others/2022/01/35969516_5bcaf676a3e98426394e538836033ea5ce2bb8c3.cab | 200 | 0 | 7317 | ['application/vnd.ms-cab-compressed'] | NULL | Windows-Update-Agent/10.0.10011.16384 Client-Protocol/2.32
16:14:18 | 192.168.1.216 | 23.38.189.225 | GET | download.windowsupdate.com | /c/msdownload/update/others/2022/01/35969515_2975e5b79f9857b7a2d7aa07e0d43359735c8e80.cab | 200 | 0 | 7313 | ['application/vnd.ms-cab-compressed'] | NULL | Windows-Update-Agent/10.0.10011.16384 Client-Protocol/2.32
16:14:18 | 192.168.1.216 | 23.38.189.225 | GET | download.windowsupdate.com | /c/msdownload/update/others/2022/01/35969632_c422aaaf8becdd90e50fb6936708c77c7f97631f.cab | 200 | 0 | 10885 | ['application/vnd.ms-cab-compressed'] | NULL | Windows-Update-Agent/10.0.10011.16384 Client-Protocol/2.32
16:14:22 | 192.168.1.216 | 23.38.189.225 | GET | au.download.windowsupdate.com | /c/msdownload/update/software/defu/2022/01/am_delta_patch_1.355.1569.0_f5fe52e10a18f6ce4bc39541e4aae4a97c270c81.exe | 206 | 0 | 2 | NULL | NULL | Microsoft-Delivery-Optimization/10.0
16:14:22 | 192.168.1.216 | 23.38.189.201 | GET | au.download.windowsupdate.com | /c/msdownload/update/software/defu/2022/01/am_delta_patch_1.355.1569.0_f5fe52e10a18f6ce4bc39541e4aae4a97c270c81.exe | 206 | 0 | 2 | NULL | NULL | Microsoft-Delivery-Optimization/10.0
16:14:22 | 192.168.1.216 | 23.38.189.225 | GET | au.download.windowsupdate.com | /c/msdownload/update/software/defu/2022/01/am_delta_patch_1.355.1569.0_f5fe52e10a18f6ce4bc39541e4aae4a97c270c81.exe | 206 | 0 | 307632 | NULL | NULL | Microsoft-Delivery-Optimization/10.0
16:15:17 | 192.168.1.216 | 8.253.189.126 | GET | ctldl.windowsupdate.com | /msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab?f622d06ddf57408d | 304 | 0 | 0 | NULL | NULL | Microsoft-CryptoAPI/10.0
[16 row(s) shown]
```

### Step 4: sql

**Thought:** Check external connections with DNS names and TLS SNI for other suspicious contacts, especially around the stealer activity.

```sql
WITH d AS (SELECT a AS ip, string_agg(DISTINCT query, ',') q FROM (SELECT query, unnest(answers) a FROM zeek_dns) GROUP BY a), s AS (SELECT id_resp_h ip, string_agg(DISTINCT server_name, ',') sni FROM zeek_ssl GROUP BY 1) SELECT c.id_resp_h, string_agg(DISTINCT CAST(c.id_resp_p AS VARCHAR), ',') ports, count(*) n, strftime(min(c.ts_utc) AT TIME ZONE 'UTC','%H:%M:%S') f, strftime(max(c.ts_utc) AT TIME ZONE 'UTC','%H:%M:%S') l, sum(c.orig_bytes) ob, sum(c.resp_bytes) rb, any_value(d.q) dns, any_value(s.sni) sni FROM zeek_conn c LEFT JOIN d ON d.ip=c.id_resp_h LEFT JOIN s ON s.ip=c.id_resp_h WHERE c.id_orig_h='192.168.1.216' AND c.id_resp_h NOT LIKE '192.168.1.%' AND c.id_resp_h NOT LIKE '224.%' AND c.id_resp_h NOT LIKE '239.%' AND c.id_resp_h NOT LIKE '%255' GROUP BY 1 ORDER BY f
```

Result (exactly as the agent saw it):

```
id_resp_h | ports | n | f | l | ob | rb | dns | sni
52.168.112.67 | 443 | 2 | 16:04:21 | 16:09:42 | 16363 | 13798 | self.events.data.microsoft.com | self.events.data.microsoft.com
20.50.80.210 | 443 | 1 | 16:04:53 | 16:04:53 | 1905 | 4860 | v20.events.data.microsoft.com | v20.events.data.microsoft.com
204.79.197.203 | 443 | 1 | 16:04:54 | 16:04:54 | 985 | 8582 | api.msn.com | api.msn.com
204.79.197.200 | 443 | 3 | 16:04:56 | 16:16:10 | 8150 | 21677 | www.bing.com | www.bing.com
52.183.220.149 | 443 | 4 | 16:05:08 | 16:14:11 | 2933 | 20849 | settings-win.data.microsoft.com | settings-win.data.microsoft.com
20.189.173.1 | 443 | 1 | 16:06:34 | 16:06:34 | 17608 | 6488 | v10.events.data.microsoft.com | v10.events.data.microsoft.com
104.212.67.47 | 443 | 1 | 16:07:09 | 16:07:09 | 2152 | 6850 | pti.store.microsoft.com | pti.store.microsoft.com
40.83.240.146 | 443 | 1 | 16:07:09 | 16:07:09 | 2249 | 4622 | client.wns.windows.com | client.wns.windows.com
2.56.57.108 | 80 | 1 | 16:07:32 | 16:07:32 | 383970 | 3034913 | NULL | NULL
52.249.36.204 | 443 | 1 | 16:14:17 | 16:14:17 | 23354 | 61682 | fe2cr.update.microsoft.com | fe2cr.update.microsoft.com
23.38.189.225 | 80 | 2 | 16:14:18 | 16:14:22 | 1424 | 334999 | download.windowsupdate.com,au.download.windowsupdate.com | NULL
52.178.17.2 | 443 | 5 | 16:14:18 | 16:14:32 | 17018 | 24303 | v10.events.data.microsoft.com | v10.events.data.microsoft.com
20.54.89.15 | 443 | 1 | 16:14:19 | 16:14:19 | 15158 | 4853 | fe3cr.delivery.mp.microsoft.com | fe3cr.delivery.mp.microsoft.com
52.179.216.235 | 443 | 1 | 16:14:21 | 16:14:21 | 680 | 3169 | geo.prod.do.dsp.mp.microsoft.com | geo.prod.do.dsp.mp.microsoft.com
23.38.189.201 | 80 | 1 | 16:14:22 | 16:14:22 | 336 | 390 | au.download.windowsupdate.com,download.windowsupdate.com | NULL
184.50.62.43 | 443 | 2 | 16:14:22 | 16:14:22 | 1670 | 13579 | kv801.prod.do.dsp.mp.microsoft.com,cp801.prod.do.dsp.mp.microsoft.com | cp801.prod.do.dsp.mp.microsoft.com,kv801.prod.do.dsp.mp.microsoft.com
8.253.189.126 | 80 | 1 | 16:15:17 | 16:15:17 | 287 | 334 | ctldl.windowsupdate.com | NULL
[17 row(s) shown]
```

### Step 5: sql

**Thought:** unused

```sql
SELECT query, qtype_name, rcode_name, answers, count(*) n, min(ts_utc) f FROM zeek_dns WHERE ts_utc BETWEEN '2022-01-07 16:06:00+00' AND '2022-01-07 16:09:00+00' GROUP BY ALL ORDER BY f
```

Result (exactly as the agent saw it):

```
query | qtype_name | rcode_name | answers | n | f
v10.events.data.microsoft.com | A | NOERROR | ['global.asimov.events.data.trafficmanager.net', 'onedscolprdwus00.westus.cloudapp.azure.com', '20.189.173.1'] | 1 | 2022-01-07 16:06:34.628885+00:00
client.wns.windows.com | A | NOERROR | ['wns.notify.trafficmanager.net', '40.83.240.146'] | 1 | 2022-01-07 16:07:09.707631+00:00
pti.store.microsoft.com | A | NOERROR | ['sfd-production.azurefd.net', 'global-geo-afdthirdparty-unicast.trafficmanager.net', 'las01r3.msedge.net', '104.212.67.47'] | 1 | 2022-01-07 16:07:09.810602+00:00
[3 row(s) shown]
```

### Step 6: sql

**Thought:** Check for a delivery vector and anything notable around the infection: SMB file activity, internal connections to non-DC hosts, and the conn record to the C2.

```sql
SELECT 'smbfile' k, strftime(ts_utc AT TIME ZONE 'UTC','%H:%M:%S') t, id_resp_h, CAST(id_resp_p AS VARCHAR) p, action a, coalesce(path,'') || ' | ' || coalesce(name,'') b FROM zeek_smb_files UNION ALL SELECT 'smbmap', strftime(ts_utc AT TIME ZONE 'UTC','%H:%M:%S'), id_resp_h, CAST(id_resp_p AS VARCHAR), share_type, path FROM zeek_smb_mapping UNION ALL SELECT 'conn_other', strftime(ts_utc AT TIME ZONE 'UTC','%H:%M:%S'), id_resp_h, CAST(id_resp_p AS VARCHAR), coalesce(service,'') || ' ' || conn_state || ' dur=' || coalesce(CAST(round(duration,1) AS VARCHAR),''), id_orig_h || ' ob=' || coalesce(CAST(orig_bytes AS VARCHAR),'') || ' rb=' || coalesce(CAST(resp_bytes AS VARCHAR),'') FROM zeek_conn WHERE id_resp_h IN ('2.56.57.108','192.168.1.2') OR id_orig_h IN ('2.56.57.108','192.168.1.2') ORDER BY t
```

Result (exactly as the agent saw it):

```
k | t | id_resp_h | p | a | b
conn_other | 16:04:09 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=65 rb=140
conn_other | 16:04:09 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=222 rb=190
conn_other | 16:04:09 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=222 rb=190
conn_other | 16:04:09 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=65 rb=140
conn_other | 16:04:09 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=53 rb=117
conn_other | 16:04:09 | 192.168.1.2 | 389 | ldap_tcp,krb,gssapi RSTR dur=1.2 | 192.168.1.216 ob=2450 rb=2983
conn_other | 16:04:09 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=46 rb=62
smbmap | 16:04:10 | 192.168.1.2 | 445 | PIPE | \\SPOONWATCH-DC.spoonwatch.net\IPC$
conn_other | 16:04:10 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=269 rb=211
conn_other | 16:04:10 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=34 rb=109
conn_other | 16:04:10 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=244 rb=224
conn_other | 16:04:10 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=325 rb=1811
conn_other | 16:04:10 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=1870 rb=1809
conn_other | 16:04:10 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=1854 rb=1793
conn_other | 16:04:10 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=1649 rb=1678
conn_other | 16:04:10 | 192.168.1.2 | 49667 | krb,gssapi,dce_rpc SF dur=87.5 | 192.168.1.216 ob=6142 rb=2482
conn_other | 16:04:10 | 192.168.1.2 | 445 | gssapi,smb,krb RSTO dur=185.1 | 192.168.1.216 ob=19049 rb=17432
conn_other | 16:04:10 | 192.168.1.2 | 49667 | krb,gssapi,dce_rpc SF dur=27.5 | 192.168.1.216 ob=7116 rb=3002
conn_other | 16:04:10 | 192.168.1.2 | 49676 | dce_rpc SF dur=27.5 | 192.168.1.216 ob=1992 rb=1384
conn_other | 16:04:10 | 192.168.1.2 | 135 | dce_rpc SF dur=27.5 | 192.168.1.216 ob=832 rb=796
conn_other | 16:04:10 | 192.168.1.2 | 135 | dce_rpc SF dur=27.5 | 192.168.1.216 ob=328 rb=352
conn_other | 16:04:10 | 192.168.1.2 | 389 | ldap_tcp,krb,gssapi RSTR dur=0.5 | 192.168.1.216 ob=3885 rb=4336
conn_other | 16:04:10 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=244 rb=224
conn_other | 16:04:10 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=223 rb=190
conn_other | 16:04:10 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=324 rb=1811
conn_other | 16:04:10 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=222 rb=190
conn_other | 16:04:10 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=324 rb=1811
conn_other | 16:04:10 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=266 rb=190
conn_other | 16:04:10 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=223 rb=190
conn_other | 16:04:10 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=244 rb=224
conn_other | 16:04:10 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=89 rb=153
conn_other | 16:04:10 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=34 rb=50
conn_other | 16:04:10 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=84 rb=148
conn_other | 16:04:10 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=88 rb=152
conn_other | 16:04:10 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=37 rb=112
conn_other | 16:04:10 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=222 rb=190
conn_other | 16:04:11 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=201 rb=194
conn_other | 16:04:11 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=89 rb=153
conn_other | 16:04:11 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=74 rb=138
conn_other | 16:04:11 | 192.168.1.2 | 53 | dns SF dur=0.0 | 192.168.1.216 ob=46 rb=62
conn_other | 16:04:11 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=201 rb=194
conn_other | 16:04:11 | 192.168.1.2 | 389 | ldap_udp SF dur=0.0 | 192.168.1.216 ob=222 rb=190
conn_other | 16:04:11 | 192.168.1.2 | 49667 | krb,gssapi,dce_rpc SF dur=58.8 | 192.168.1.216 ob=3579 rb=981
conn_other | 16:04:11 | 192.168.1.2 | 389 |  RSTR dur=0.0 | 192.168.1.216 ob=0 rb=0
conn_other | 16:04:11 | 192.168.1.2 | 389 |  RSTR dur=0.0 | 192.168.1.216 ob=0 rb=0
conn_other | 16:04:11 | 192.168.1.2 | 389 |  RSTR dur=0.0 | 192.168.1.216 ob=0 rb=0
conn_other | 16:04:11 | 192.168.1.2 | 389 |  RSTR dur=0.0 | 192.168.1.216 ob=0 rb=0
conn_other | 16:04:11 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=1854 rb=1793
conn_other | 16:04:11 | 192.168.1.2 | 88 | krb_tcp RSTR dur=0.0 | 192.168.1.216 ob=1870 rb=1809
conn_other | 16:04:11 | 192.168.1.2 | 135 | dce_rpc SF dur=58.9 | 192.168.1.216 ob=328 rb=280
[50 row(s) shown; MORE ROWS EXIST (cap 50 rows / 6000 chars): aggregate or filter to see them]
```

### Step 7: sql

**Thought:** unused

```sql
SELECT 1
```

Result (exactly as the agent saw it):

```
1
1
[1 row(s) shown]
```

### Step 8: sql

**Thought:** The directive says the DC is 192.168.1.9, but traffic goes to 192.168.1.2. Check what DNS resolves for the DC and whether .9 appears at all.

```sql
SELECT 'dns' k, query a, array_to_string(answers, ',') b, count(*) n FROM zeek_dns WHERE lower(query) LIKE '%spoonwatch%' AND answers IS NOT NULL GROUP BY ALL UNION ALL SELECT 'ip192.168.1.9', id_orig_h, id_resp_h, count(*) FROM zeek_conn WHERE id_orig_h='192.168.1.9' OR id_resp_h='192.168.1.9' GROUP BY ALL UNION ALL SELECT 'ntlmserver', id_resp_h, server_dns_computer_name, count(*) FROM zeek_ntlm GROUP BY ALL UNION ALL SELECT 'c2conn', conn_state || ' ' || CAST(ts_utc AS VARCHAR), 'dur=' || CAST(duration AS VARCHAR) || ' ob=' || orig_bytes || ' rb=' || resp_bytes || ' sport=' || id_orig_p, 1 FROM zeek_conn WHERE id_resp_h='2.56.57.108' UNION ALL SELECT 'dns_c2era', query, coalesce(array_to_string(answers, ','),''), count(*) FROM zeek_dns WHERE ts_utc BETWEEN '2022-01-07 16:07:10+00' AND '2022-01-07 16:14:00+00' GROUP BY ALL
```

Result (exactly as the agent saw it):

```
k | a | b | n
dns | spoonwatch.net | 192.168.1.2 | 1
dns | _ldap._tcp.default-first-site-name._sites.dc._msdcs.spoonwatch.net | spoonwatch-dc.spoonwatch.net | 3
dns | spoonwatch-dc.spoonwatch.net | 192.168.1.2 | 2
dns | _ldap._tcp.default-first-site-name._sites.forestdnszones.spoonwatch.net | spoonwatch-dc.spoonwatch.net | 1
dns | _ldap._tcp.default-first-site-name._sites.domaindnszones.spoonwatch.net | spoonwatch-dc.spoonwatch.net | 1
dns | _ldap._tcp.default-first-site-name._sites.spoonwatch.net | spoonwatch-dc.spoonwatch.net | 1
dns | _ldap._tcp.dc._msdcs.spoonwatch.net | spoonwatch-dc.spoonwatch.net | 1
dns | _kerberos._tcp.default-first-site-name._sites.dc._msdcs.spoonwatch.net | spoonwatch-dc.spoonwatch.net | 1
ntlmserver | 192.168.1.2 | SPOONWATCH-DC.spoonwatch.net | 3
c2conn | RSTO 2022-01-07 16:07:32.062756+00 | dur=5.082288026809692 ob=383970 rb=3034913 sport=49738 | 1
[10 row(s) shown]
```

### Step 9: sql

**Thought:** Check the files exchanged with the C2 and which LAN hosts appear in the capture, to confirm scope before reporting.

```sql
SELECT 'file' k, strftime(ts_utc AT TIME ZONE 'UTC','%H:%M:%S') a, coalesce(mime_type,'') b, coalesce(filename,'') c, CAST(seen_bytes AS VARCHAR) d, CAST(is_orig AS VARCHAR) e FROM zeek_files WHERE uid IN (SELECT uid FROM zeek_conn WHERE id_resp_h='2.56.57.108') UNION ALL SELECT 'lanhost', id_orig_h, CAST(count(*) AS VARCHAR), '', '', '' FROM zeek_conn WHERE id_orig_h LIKE '192.168.1.%' GROUP BY id_orig_h ORDER BY k, a
```

Result (exactly as the agent saw it):

```
k | a | b | c | d | e
file | 16:07:32 | application/x-dosexec |  | 144848 | false
file | 16:07:32 | application/x-dosexec |  | 645592 | false
file | 16:07:33 | application/x-dosexec |  | 334288 | false
file | 16:07:33 | application/x-dosexec |  | 137168 | false
file | 16:07:34 | application/x-dosexec |  | 440120 | false
file | 16:07:34 | application/x-dosexec |  | 1246160 | false
file | 16:07:34 | application/x-dosexec |  | 83784 | false
file | 16:07:35 | application/zip | _5861695120.zip | 379485 | true
lanhost | 192.168.1.216 | 165 |  |  | 
[9 row(s) shown]
```

### Step 10: answer

**Thought:** The host, the infection traffic and the scope are established, so I can write the report.

## 6. Answer to the user

# Incident report: information-stealer infection on DESKTOP-GXMYNO2

## 1. Executive summary
- **When:** 2022-01-07, starting 16:07:32 UTC. The single connection to the malicious server lasted about 5 seconds. The capture runs from about 16:04:09 to 16:16:39 UTC.
- **Who:** host **DESKTOP-GXMYNO2** (192.168.1.216), with domain user **steve.smith** seen on it.
- **What:** the host contacted **2.56.57.108** over plain HTTP. It downloaded seven Windows executables or DLLs disguised as `.jpg` files, requested `/osk//main.php`, then uploaded a ZIP archive (`_5861695120.zip`) to `/osk/`.
- **Malware:** Suricata flagged the traffic as **Vidar/Arkei/Megumin/Oski Stealer**. The signature covers that whole group. The `/osk/` path suggests Oski, but that is my inference.
- **Impact:** treat data as stolen. An alert reports a `Chrome_Default.txt` name inside the zipped upload, which points to browser data being taken. The server answered the requests with HTTP 200 (`zeek_http`). I could not see the archive's contents.

## 2. Infected host
| Item | Value | Source |
|---|---|---|
| Hostname | DESKTOP-GXMYNO2 (DESKTOP-GXMYNO2.spoonwatch.net) | `zeek_dhcp` |
| IP address | 192.168.1.216 | `zeek_dhcp` |
| MAC address | 9c:5c:8e:32:58:f9 | `zeek_dhcp` |
| Windows user | steve.smith (domain SPOONWATCH) | `zeek_kerberos`, `zeek_ntlm` |

## 3. Timeline (UTC, 2022-01-07)
| Time | Event |
|---|---|
| 16:04:09 | Capture starts with the host's DHCP exchange; domain activity follows |
| 16:07:32 | Connection to 2.56.57.108:80 opens; first download |
| 16:07:32 to 16:07:34 | Seven executable/DLL downloads (`zeek_http`, `zeek_files`) |
| 16:07:35 | POST to `/osk//main.php`, then ZIP upload to `/osk/` |
| about 16:07:37 | Connection ends (reset by the host) |

## 4. Indicators of compromise
**IP address**
- `2.56.57.108` (TCP 80): download and upload server

**Domains**
- None found for the malicious server. The requests used the bare IP as the Host header, and I saw no DNS name resolving to it.

**URLs** (all HTTP **POST**)
- `http://2.56.57.108/osk//1.jpg`
- `http://2.56.57.108/osk//2.jpg`
- `http://2.56.57.108/osk//3.jpg`
- `http://2.56.57.108/osk//4.jpg`
- `http://2.56.57.108/osk//5.jpg`
- `http://2.56.57.108/osk//6.jpg`
- `http://2.56.57.108/osk//7.jpg`
- `http://2.56.57.108/osk//main.php`
- `http://2.56.57.108/osk/` (upload)

**Other**
- Uploaded file: `_5861695120.zip` (379,485 bytes seen by Zeek)
- No User-Agent header was recorded on the requests to this server

## 5. Scope and notes
- **Domain controller address differs from your description.** In this capture, SPOONWATCH-DC.spoonwatch.net is **192.168.1.2**, not 192.168.1.9. I saw no connections to or from 192.168.1.9. Please check your records.
- 192.168.1.216 is the only 192.168.1.x host that originated connections in `zeek_conn`. This capture cannot clear other machines on the LAN.
- The other external destinations I reviewed had Microsoft, Windows Update, Bing or MSN names. I did not treat them as indicators.
- The NTLM alerts at 16:04:51 are informational, between the host and the DC. I did not treat them as part of the infection.

## 6. Recommended actions
1. Isolate DESKTOP-GXMYNO2 and reimage it after collecting forensic data.
2. Reset steve.smith's password, plus any credentials saved in that user's browsers, and revoke active sessions.
3. Block 2.56.57.108 and search proxy and firewall logs for it and for the `/osk/` paths.
4. Check the host to find how the malware arrived and ran. The traffic reviewed does not show this.

Confidence: 0.93

Open questions:

- Initial infection vector and time of execution: the HTTP and DNS traffic reviewed shows no clear delivery download before 16:07:32. TLS contents are not visible, and there are no endpoint logs.
- Exactly what data was stolen: the contents of the uploaded ZIP were not available. Only the alert's reference to Chrome_Default.txt hints at them.
- Exact malware family: the Suricata signature covers Vidar, Arkei, Megumin and Oski.
- File hashes for the downloaded binaries and the ZIP are not in the index tables queried.
- Why the stated DC address (192.168.1.9) differs from the observed one (192.168.1.2).
- Whether the malware persisted on the host or removed itself: network data cannot show this.

## 7. Findings checked by code

Each finding's evidence query was re-run on the index; the cited values must appear in its result.

| # | finding | check | detail |
|---|---|---|---|
| 1 | The host at 192.168.1.216 is DESKTOP-GXMYNO2 with MAC 9c:5c:8e:32:58:f9. | **VERIFIED** | all 3 value(s) found |
| 2 | The domain user steve.smith authenticated from 192.168.1.216 on DESKTOP-GXMYNO2. | **VERIFIED** | all 4 value(s) found |
| 3 | Suricata raised 9 Vidar/Arkei/Megumin/Oski Stealer alerts for traffic from 192.168.1.216 to 2.56.57.108. | **VERIFIED** | all 4 value(s) found |
| 4 | The host POSTed to seven .jpg URLs that returned executables, then to main.php, then uploaded _5861695120.zip to /osk/. | **VERIFIED** | all 12 value(s) found |
| 5 | An alert flagged a Chrome_Default.txt filename inside the zipped outbound POST. | **VERIFIED** | all 2 value(s) found |
| 6 | There was one connection to 2.56.57.108, from source port 49738, ending in a reset by the originator (RSTO). | **VERIFIED** | all 4 value(s) found |
| 7 | The domain controller spoonwatch-dc.spoonwatch.net resolves to 192.168.1.2, not 192.168.1.9. | **VERIFIED** | all 1 value(s) found |
| 8 | No connections involve 192.168.1.9. | **VERIFIED** | all 1 value(s) found |
| 9 | 192.168.1.216 is the only 192.168.1.x connection originator, with 165 connections. | **VERIFIED** | all 2 value(s) found |

<details><summary>Evidence queries</summary>

1. values: `192.168.1.216`, `9c:5c:8e:32:58:f9`, `DESKTOP-GXMYNO2`

```sql
SELECT client_addr, mac, host_name, client_fqdn FROM zeek_dhcp
```

2. values: `192.168.1.216`, `steve.smith`, `DESKTOP-GXMYNO2`, `SPOONWATCH`

```sql
SELECT id_orig_h, username, hostname, domainname FROM zeek_ntlm WHERE username IS NOT NULL
```

3. values: `ET MALWARE Vidar/Arkei/Megumin/Oski Stealer HTTP POST Pattern`, `192.168.1.216`, `2.56.57.108`, `9`

```sql
SELECT signature, src_ip, dest_ip, count(*) AS n FROM suricata_alerts WHERE signature LIKE '%Oski%' GROUP BY ALL
```

4. values: `2.56.57.108`, `/osk//1.jpg`, `/osk//2.jpg`, `/osk//3.jpg`, `/osk//4.jpg`, `/osk//5.jpg`, `/osk//6.jpg`, `/osk//7.jpg`, `/osk//main.php`, `/osk/`, `_5861695120.zip`, `application/x-dosexec`

```sql
SELECT host, uri, method, status_code, resp_mime_types, orig_filenames, request_body_len FROM zeek_http WHERE id_resp_h='2.56.57.108' ORDER BY ts
```

5. values: `ET HUNTING Suspicious Zipped Filename in Outbound POST Request (Chrome_Default.txt)`, `2.56.57.108`

```sql
SELECT signature, src_ip, dest_ip FROM suricata_alerts WHERE signature LIKE '%Chrome_Default%'
```

6. values: `49738`, `RSTO`, `383970`, `3034913`

```sql
SELECT id_orig_h, id_orig_p, id_resp_h, id_resp_p, conn_state, orig_bytes, resp_bytes FROM zeek_conn WHERE id_resp_h='2.56.57.108'
```

7. values: `192.168.1.2`

```sql
SELECT DISTINCT query, array_to_string(answers, ',') AS answer FROM zeek_dns WHERE lower(query)='spoonwatch-dc.spoonwatch.net' AND answers IS NOT NULL
```

8. values: `0`

```sql
SELECT count(*) AS n FROM zeek_conn WHERE id_orig_h='192.168.1.9' OR id_resp_h='192.168.1.9'
```

9. values: `192.168.1.216`, `165`

```sql
SELECT id_orig_h, count(*) AS n FROM zeek_conn WHERE id_orig_h LIKE '192.168.1.%' GROUP BY id_orig_h
```

</details>

## 8. Cost

- identify: $0.0262 (list-price estimate)
- agent: 10 step(s), $1.1988 (list-price estimate)

