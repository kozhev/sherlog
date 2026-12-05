# Sherlog ask: run `20261205T163300Z-3eeee4`

## 1. The user's request

> Our alerts say a host on our LAN got infected with malware. LAN is 172.17.0.0/24, domain bepositive.com, domain controller 172.17.0.17 (WIN-CTL9XBQ9Y19). Write me an incident report from this pcap: an executive summary (when, who, what happened), the victim details (hostname, IP address, MAC address, Windows user account name), and the indicators of compromise (IP addresses, domains and URLs of the malicious activity).

Files given:

- `input/1-pcap-koi-stealer/capture.pcap` (2,129,659 bytes, pcap)

## 2. What each file is (identify, before the directive is used)

- `capture.pcap` → **capture.pcap**: libpcap packet capture (v2.4, Ethernet, microsecond timestamps) (confidence 0.99, after checks 0.99)

## 4. Index built from the files

| table | rows | produced by |
|---|---:|---|
| `suricata_alerts` | 105 | view over suricata_eve: alerts only |
| `suricata_eve` | 985 | Suricata eve.json (ET Open rules): all events |
| `zeek_conn` | 278 | Zeek conn.log |
| `zeek_dce_rpc` | 66 | Zeek dce_rpc.log |
| `zeek_dhcp` | 1 | Zeek dhcp.log |
| `zeek_dns` | 108 | Zeek dns.log |
| `zeek_files` | 64 | Zeek files.log |
| `zeek_http` | 57 | Zeek http.log |
| `zeek_kerberos` | 39 | Zeek kerberos.log |
| `zeek_ldap` | 25 | Zeek ldap.log |
| `zeek_ldap_search` | 26 | Zeek ldap_search.log |
| `zeek_ntlm` | 5 | Zeek ntlm.log |
| `zeek_ocsp` | 10 | Zeek ocsp.log |
| `zeek_quic` | 3 | Zeek quic.log |
| `zeek_smb_files` | 1 | Zeek smb_files.log |
| `zeek_smb_mapping` | 11 | Zeek smb_mapping.log |
| `zeek_ssl` | 53 | Zeek ssl.log |
| `zeek_x509` | 21 | Zeek x509.log |

Tools: zeek_image=`zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366`, suricata_image=`jasonish/suricata@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3`, suricata_rules_sha256=`1fb66953efe69d34069f8164d75cd80649516cb9313b0b0750c3fd77f72319c6`, hayabusa_binary=`.tools/hayabusa/hayabusa-4.4.0-lin-x64-musl`, hayabusa_sha256=`71d513347c53ac21a84285a6de31e6a8dc6779ec326ac7835299e2c953b5e2ae`

## 5. Agent steps (sonnet)

### Step 1: sql

**Thought:** Start with the alerts summary to identify the infected host and malicious endpoints.

```sql
SELECT signature, src_ip, dest_ip, dest_port, count(*) n, min(timestamp) first, max(timestamp) last FROM suricata_alerts GROUP BY ALL ORDER BY first LIMIT 50
```

Result (exactly as the agent saw it):

```
signature | src_ip | dest_ip | dest_port | n | first | last
ET INFO Microsoft Connection Test | 172.17.0.99 | 23.220.251.149 | 80 | 1 | 2024-09-04 17:32:31.990306+00:00 | 2024-09-04 17:32:31.990306+00:00
ET INFO Microsoft Connection Test | 172.17.0.99 | 23.220.251.158 | 80 | 1 | 2024-09-04 17:32:33.086451+00:00 | 2024-09-04 17:32:33.086451+00:00
SURICATA Applayer Detect protocol only one direction | 172.17.0.99 | 172.17.0.17 | 139 | 5 | 2024-09-04 17:33:08.170951+00:00 | 2024-09-04 17:35:08.334485+00:00
ET HUNTING GENERIC SUSPICIOUS POST to Dotted Quad with Fake Browser 1 | 172.17.0.99 | 79.124.78.197 | 80 | 48 | 2024-09-04 17:35:07.856792+00:00 | 2024-09-04 18:31:55.927104+00:00
SURICATA HTTP Request abnormal Content-Encoding header | 172.17.0.99 | 79.124.78.197 | 80 | 48 | 2024-09-04 17:35:07.856792+00:00 | 2024-09-04 18:31:55.927104+00:00
ET MALWARE Win32/Koi Stealer CnC Checkin (GET) | 172.17.0.99 | 79.124.78.197 | 80 | 1 | 2024-09-04 17:35:12.026959+00:00 | 2024-09-04 17:35:12.026959+00:00
ET ATTACK_RESPONSE Koi Loader/Stealer CnC Config Inbound | 79.124.78.197 | 172.17.0.99 | 49816 | 1 | 2024-09-04 17:35:12.546136+00:00 | 2024-09-04 17:35:12.546136+00:00
[7 row(s) shown]
```

### Step 2: sql

**Thought:** Get victim identity: DHCP (MAC, hostname) and Kerberos client names.

```sql
SELECT 'dhcp' k, concat_ws(' | ', client_addr, assigned_addr, mac, host_name, client_fqdn, domain) v, 1 n FROM zeek_dhcp UNION ALL SELECT 'krb', concat_ws(' | ', id_orig_h, client, service), count(*) FROM zeek_kerberos GROUP BY ALL UNION ALL SELECT 'ntlm', concat_ws(' | ', id_orig_h, hostname, server_nb_computer_name), count(*) FROM zeek_ntlm GROUP BY ALL
```

Result (exactly as the agent saw it):

```
k | v | n
dhcp | 172.17.0.99 | 172.17.0.99 | 18:3d:a2:b6:8d:c4 | DESKTOP-RNVO9AT | DESKTOP-RNVO9AT.bepositive.com | bepositive.com | 1
krb | 172.17.0.99 | afletcher/BEPOSITIVE.COM | ldap/win-ctl9xbq9y19.bepositive.com | 1
krb | 172.17.0.99 | /BEPOSITIVE.COM | LDAP/WIN-CTL9XBQ9Y19.bepositive.com/bepositive.com | 20
krb | 172.17.0.99 | afletcher/BEPOSITIVE.COM | cifs/WIN-CTL9XBQ9Y19 | 1
krb | 172.17.0.99 | /BEPOSITIVE.COM | cifs/WIN-CTL9XBQ9Y19.bepositive.com | 5
krb | 172.17.0.99 | afletcher/BEPOSITIVE.COM | krbtgt/BEPOSITIVE.COM | 1
krb | 172.17.0.99 | /BEPOSITIVE.COM | ldap/win-ctl9xbq9y19.bepositive.com/bepositive.com | 1
krb | 172.17.0.99 | afletcher/BEPOSITIVE | krbtgt/BEPOSITIVE | 1
krb | 172.17.0.99 | afletcher/BEPOSITIVE | krbtgt/BEPOSITIVE.COM | 1
krb | 172.17.0.99 | /BEPOSITIVE.COM | cifs/WIN-CTL9XBQ9Y19 | 1
krb | 172.17.0.99 | afletcher/BEPOSITIVE.COM | cifs/WIN-CTL9XBQ9Y19.bepositive.com | 1
krb | 172.17.0.99 | /BEPOSITIVE.COM | ldap/win-ctl9xbq9y19.bepositive.com | 4
krb | 172.17.0.99 | afletcher/BEPOSITIVE.COM | host/desktop-rnvo9at.bepositive.com | 1
krb | 172.17.0.99 | afletcher/BEPOSITIVE.COM | LDAP/WIN-CTL9XBQ9Y19.bepositive.com/bepositive.com | 1
ntlm | 172.17.0.99 | DESKTOP-RNVO9AT | WIN-CTL9XBQ9Y19 | 5
[15 row(s) shown]
```

### Step 3: sql

**Thought:** Review HTTP traffic to find C2 URLs and any payload downloads.

```sql
SELECT host, id_resp_h, method, CASE WHEN length(uri)>120 THEN left(uri,120) ELSE uri END uri, left(user_agent,80) ua, status_code, resp_mime_types, count(*) n, min(ts_utc) first, max(ts_utc) last, sum(request_body_len) req, sum(response_body_len) resp FROM zeek_http GROUP BY ALL ORDER BY first LIMIT 40
```

Result (exactly as the agent saw it):

```
host | id_resp_h | method | uri | ua | status_code | resp_mime_types | n | first | last | req | resp
www.msftconnecttest.com | 23.220.251.149 | GET | /connecttest.txt | Microsoft NCSI | 200 | ['text/plain'] | 1 | 2024-09-04 17:32:31.936110+00:00 | 2024-09-04 17:32:31.936110+00:00 | 0 | 22
www.msftconnecttest.com | 23.220.251.158 | GET | /connecttest.txt | Microsoft NCSI | 200 | ['text/plain'] | 1 | 2024-09-04 17:32:33.035136+00:00 | 2024-09-04 17:32:33.035136+00:00 | 0 | 22
79.124.78.197 | 79.124.78.197 | POST | /foots.php | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; WOW64; Trident/7.0; .NET4.0C | 200 | NULL | 48 | 2024-09-04 17:35:07.211814+00:00 | 2024-09-04 18:31:53.072428+00:00 | 2046 | 0
79.124.78.197 | 79.124.78.197 | GET | /index.php?id=&subid=qIOuKk7U | NULL | 200 | ['text/plain'] | 1 | 2024-09-04 17:35:11.316859+00:00 | 2024-09-04 17:35:11.316859+00:00 | 0 | 61
79.124.78.197 | 79.124.78.197 | POST | /index.php | NULL | 200 | NULL | 1 | 2024-09-04 17:35:12.356215+00:00 | 2024-09-04 17:35:12.356215+00:00 | 105 | 1
acroipm2.adobe.com | 23.220.251.47 | GET | /assets/Owner/arm/ProcessMAU.txt | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.2; WOW64; Trident/7.0; .NET4.0C; | 200 | NULL | 1 | 2024-09-04 17:46:35.543188+00:00 | 2024-09-04 17:46:35.543188+00:00 | 0 | 4
ctldl.windowsupdate.com | 199.232.210.172 | GET | /msdownload/update/v3/static/trustedr/en/authrootstl.cab?d7a8a57aa5acd39b | Microsoft-CryptoAPI/10.0 | 304 | NULL | 1 | 2024-09-04 18:01:05.606024+00:00 | 2024-09-04 18:01:05.606024+00:00 | 0 | 0
ctldl.windowsupdate.com | 199.232.210.172 | GET | /msdownload/update/v3/static/trustedr/en/disallowedcertstl.cab?91717f420e6dda94 | Microsoft-CryptoAPI/10.0 | 304 | NULL | 1 | 2024-09-04 18:01:05.665480+00:00 | 2024-09-04 18:01:05.665480+00:00 | 0 | 0
x1.c.lencr.org | 184.29.137.96 | GET | / | Microsoft-CryptoAPI/10.0 | 304 | NULL | 1 | 2024-09-04 18:05:39.549530+00:00 | 2024-09-04 18:05:39.549530+00:00 | 0 | 0
ctldl.windowsupdate.com | 199.232.214.172 | GET | /msdownload/update/v3/static/trustedr/en/pinrulesstl.cab?a5fef2ac8502b132 | Microsoft-CryptoAPI/10.0 | 304 | NULL | 1 | 2024-09-04 18:05:39.654458+00:00 | 2024-09-04 18:05:39.654458+00:00 | 0 | 0
[10 row(s) shown]
```

### Step 4: sql

**Thought:** Check TLS server names and external connections before the first C2 contact to find the initial infection vector and any other malicious hosts.

```sql
SELECT server_name, id_resp_h, count(*) n, min(ts_utc) first, max(ts_utc) last, bool_or(established) est FROM zeek_ssl GROUP BY ALL ORDER BY first LIMIT 50
```

Result (exactly as the agent saw it):

```
server_name | id_resp_h | n | first | last | est
client.wns.windows.com | 20.10.31.115 | 1 | 2024-09-04 17:33:43.016189+00:00 | 2024-09-04 17:33:43.016189+00:00 | True
v10.events.data.microsoft.com | 20.42.73.28 | 1 | 2024-09-04 17:34:15.785470+00:00 | 2024-09-04 17:34:15.785470+00:00 | True
www.bing.com | 23.221.24.58 | 2 | 2024-09-04 17:34:35.925719+00:00 | 2024-09-04 17:34:36.854367+00:00 | True
assets.msn.com | 23.45.119.144 | 8 | 2024-09-04 17:34:36.135988+00:00 | 2024-09-04 17:54:38.585142+00:00 | True
arc.msn.com | 20.96.153.111 | 1 | 2024-09-04 17:34:36.414787+00:00 | 2024-09-04 17:34:36.414787+00:00 | True
www.msn.com | 204.79.197.203 | 2 | 2024-09-04 17:34:36.750506+00:00 | 2024-09-04 17:36:37.836563+00:00 | True
officeclient.microsoft.com | 52.109.0.91 | 1 | 2024-09-04 17:34:37.289574+00:00 | 2024-09-04 17:34:37.289574+00:00 | True
odc.officeapps.live.com | 52.109.0.142 | 1 | 2024-09-04 17:34:37.953848+00:00 | 2024-09-04 17:34:37.953848+00:00 | True
g.live.com | 20.241.44.114 | 1 | 2024-09-04 17:34:40.054518+00:00 | 2024-09-04 17:34:40.054518+00:00 | True
login.microsoftonline.com | 40.126.28.12 | 2 | 2024-09-04 17:34:40.228480+00:00 | 2024-09-04 17:35:06.398391+00:00 | True
oneclient.sfx.ms | 23.40.145.142 | 1 | 2024-09-04 17:34:40.373568+00:00 | 2024-09-04 17:34:40.373568+00:00 | True
sso.godaddy.com | 23.195.212.189 | 3 | 2024-09-04 17:34:40.627094+00:00 | 2024-09-04 17:49:36.429820+00:00 | True
inputsuggestions.msdxcdn.microsoft.com | 13.107.246.57 | 1 | 2024-09-04 17:34:56.753410+00:00 | 2024-09-04 17:34:56.753410+00:00 | True
www.bellantonicioccolato.it | 46.254.34.201 | 2 | 2024-09-04 17:35:04.852343+00:00 | 2024-09-04 17:35:09.448825+00:00 | True
windows.msn.com | 204.79.197.203 | 3 | 2024-09-04 17:36:37.393741+00:00 | 2024-09-04 17:51:36.497990+00:00 | True
api.msn.com | 204.79.197.203 | 1 | 2024-09-04 17:36:38.255794+00:00 | 2024-09-04 17:36:38.255794+00:00 | True
srtb.msn.com | 204.79.197.203 | 1 | 2024-09-04 17:36:38.456051+00:00 | 2024-09-04 17:36:38.456051+00:00 | True
th.bing.com | 23.221.24.69 | 1 | 2024-09-04 17:36:38.560998+00:00 | 2024-09-04 17:36:38.560998+00:00 | False
img-s-msn-com.akamaized.net | 23.220.251.153 | 1 | 2024-09-04 17:36:38.650380+00:00 | 2024-09-04 17:36:38.650380+00:00 | True
fd.api.iris.microsoft.com | 20.96.153.111 | 1 | 2024-09-04 17:37:51.590000+00:00 | 2024-09-04 17:37:51.590000+00:00 | True
v10.events.data.microsoft.com | 13.89.179.9 | 1 | 2024-09-04 17:40:11.405592+00:00 | 2024-09-04 17:40:11.405592+00:00 | True
storecatalogrevocation.storequality.microsoft.com | 23.194.68.140 | 1 | 2024-09-04 17:42:41.569885+00:00 | 2024-09-04 17:42:41.569885+00:00 | True
v10.events.data.microsoft.com | 20.189.173.26 | 1 | 2024-09-04 17:44:12.446145+00:00 | 2024-09-04 17:44:12.446145+00:00 | True
weathermapdata.blob.core.windows.net | 20.60.228.1 | 1 | 2024-09-04 17:45:38.677480+00:00 | 2024-09-04 17:45:38.677480+00:00 | True
assets.msn.com | 23.45.119.143 | 1 | 2024-09-04 17:48:10.745636+00:00 | 2024-09-04 17:48:10.745636+00:00 | True
login.microsoftonline.com | 40.126.28.22 | 1 | 2024-09-04 17:49:35.979960+00:00 | 2024-09-04 17:49:35.979960+00:00 | True
v10.events.data.microsoft.com | 20.189.173.1 | 1 | 2024-09-04 17:49:36.675953+00:00 | 2024-09-04 17:49:36.675953+00:00 | True
settings-win.data.microsoft.com | 40.119.249.228 | 2 | 2024-09-04 17:49:37.022281+00:00 | 2024-09-04 17:49:38.641921+00:00 | True
mobile.events.data.microsoft.com | 20.189.173.18 | 2 | 2024-09-04 18:00:05.290742+00:00 | 2024-09-04 18:30:05.172253+00:00 | True
ecs.office.com | 52.113.194.132 | 5 | 2024-09-04 18:00:52.228611+00:00 | 2024-09-04 18:17:05.888774+00:00 | True
v10.events.data.microsoft.com | 13.70.79.200 | 1 | 2024-09-04 18:04:38.983435+00:00 | 2024-09-04 18:04:38.983435+00:00 | True
assets.msn.com | 23.45.119.147 | 1 | 2024-09-04 18:16:49.566359+00:00 | 2024-09-04 18:16:49.566359+00:00 | True
[32 row(s) shown]
```

### Step 5: sql

**Thought:** bellantonicioccolato.it appears just before and during the first C2 contact; check its connections, DNS, certificate and the HTTP bodies/files around that window.

```sql
SELECT 'conn' k, strftime(ts_utc AT TIME ZONE 'UTC','%H:%M:%S.%f') t, concat_ws(' | ', uid, id_resp_h, id_resp_p, service, orig_bytes, resp_bytes, round(duration,2)) v FROM zeek_conn WHERE id_resp_h IN ('46.254.34.201','79.124.78.197') AND ts_utc < TIMESTAMPTZ '2024-09-04 17:36:00+00' UNION ALL SELECT 'dns', strftime(ts_utc AT TIME ZONE 'UTC','%H:%M:%S.%f'), concat_ws(' | ', query, array_to_string(answers, ',')) FROM zeek_dns WHERE ts_utc BETWEEN TIMESTAMPTZ '2024-09-04 17:34:45+00' AND TIMESTAMPTZ '2024-09-04 17:36:00+00' AND query NOT ILIKE '%bepositive%' UNION ALL SELECT 'file', strftime(ts_utc AT TIME ZONE 'UTC','%H:%M:%S.%f'), concat_ws(' | ', uid, source, mime_type, seen_bytes, id_resp_h) FROM zeek_files WHERE id_resp_h IN ('46.254.34.201','79.124.78.197') AND ts_utc < TIMESTAMPTZ '2024-09-04 17:36:00+00' ORDER BY t LIMIT 50
```

Result (exactly as the agent saw it):

```
k | t | v
dns | 17:34:56.652976 | inputsuggestions.msdxcdn.microsoft.com | msdx-cdn-y86ykn8r9v.azureedge.net,msdx-cdn-y86ykn8r9v.afd.azureedge.net,azureedge-t-prod.trafficmanager.net,shed.dual-low.s-part-0029.t-0009.t-msedge.net,s-part-0029.t-0009.t-msedge.net,13.107.246.57
conn | 17:35:04.635538 | CMtMHk5kSvwiXn54 | 46.254.34.201 | 443 | ssl | 1016 | 207136 | 101.95
dns | 17:35:06.710868 | sso.godaddy.com | sso.godaddy.com-v1.edgekey.net,e6225.x.akamaiedge.net,23.195.212.189
conn | 17:35:06.753489 | C2l6Yv2pzoHWb5oUwg | 79.124.78.197 | 80 | http | 1294 | 504 | 70.6
file | 17:35:07.211814 | C2l6Yv2pzoHWb5oUwg | HTTP | text/plain | 94 | 79.124.78.197
file | 17:35:07.858400 | C2l6Yv2pzoHWb5oUwg | HTTP | text/plain | 112 | 79.124.78.197
file | 17:35:08.684142 | C2l6Yv2pzoHWb5oUwg | HTTP | text/plain | 40 | 79.124.78.197
conn | 17:35:09.265242 | C7MILkn1hCSIm8yi | 46.254.34.201 | 443 | ssl | 586 | 461389 | 4.05
conn | 17:35:10.933124 | CL3Mpd3ZyngnACZ9d4 | 79.124.78.197 | 80 | http | 266 | 409 | 2.39
file | 17:35:11.971711 | CL3Mpd3ZyngnACZ9d4 | HTTP | text/plain | 61 | 79.124.78.197
file | 17:35:12.546458 | CL3Mpd3ZyngnACZ9d4 | HTTP | 105 | 79.124.78.197
file | 17:35:13.222746 | CL3Mpd3ZyngnACZ9d4 | HTTP | 1 | 79.124.78.197
[12 row(s) shown]
```

### Step 6: sql

**Thought:** Confirm DNS and certificate for the suspicious .it domain, look for external connections not covered by HTTP/TLS, and check LDAP for the user's full name.

```sql
SELECT 'dns' k, concat_ws(' | ', query, array_to_string(answers, ',')) v, count(*) n, min(ts_utc) first FROM zeek_dns WHERE query ILIKE '%bellanton%' GROUP BY ALL UNION ALL SELECT 'cert', concat_ws(' | ', s.server_name, x.certificate_subject, x.certificate_issuer, s.version), count(*), min(s.ts_utc) FROM zeek_ssl s LEFT JOIN zeek_x509 x ON x.fingerprint = s.cert_chain_fps[1] WHERE s.id_resp_h='46.254.34.201' GROUP BY ALL UNION ALL SELECT 'other_ext', concat_ws(' | ', c.id_resp_h, c.id_resp_p, c.proto, c.service, c.conn_state), count(*), min(c.ts_utc) FROM zeek_conn c WHERE c.id_orig_h='172.17.0.99' AND NOT c.local_resp AND c.id_resp_h NOT LIKE '224.%' AND c.id_resp_h NOT LIKE '239.%' AND c.id_resp_h NOT LIKE '255.%' AND c.uid NOT IN (SELECT uid FROM zeek_ssl) AND c.uid NOT IN (SELECT uid FROM zeek_http) AND c.id_resp_p<>53 GROUP BY ALL UNION ALL SELECT 'ldap', concat_ws(' | ', base_object, filter, result_count), count(*), min(ts_utc) FROM zeek_ldap_search WHERE base_object ILIKE '%fletcher%' OR filter ILIKE '%fletcher%' GROUP BY ALL ORDER BY k, first LIMIT 40
```

Result (exactly as the agent saw it):

```
k | v | n | first
cert | www.bellantonicioccolato.it | TLSv13 | 2 | 2024-09-04 17:35:04.852343+00:00
ldap | CN=Andrew Fletcher,CN=Users,DC=bepositive,DC=com | (objectClass=user) | 1 | 4 | 2024-09-04 17:37:50.875904+00:00
other_ext | 79.124.78.197 | 80 | tcp | SH | 16 | 2024-09-04 17:54:18.026133+00:00
other_ext | 79.124.78.197 | 80 | tcp | OTH | 8 | 2024-09-04 17:54:43.866943+00:00
[4 row(s) shown]
```

### Step 7: sql

**Thought:** Check whether the .it domain was resolved by DNS in Suricata data, get exact C2 request timing and URLs, and look for any lateral activity from the victim toward the DC or other LAN hosts.

```sql
SELECT 'suri_dns_it' k, concat_ws(' | ', src_ip, dest_ip, CAST(dns.queries AS VARCHAR)) v, count(*) n, min(timestamp) first, max(timestamp) last FROM suricata_eve WHERE event_type='dns' AND CAST(dns AS VARCHAR) ILIKE '%bellanton%' GROUP BY ALL UNION ALL SELECT 'http_c2', concat_ws(' | ', method, 'http://'||host||uri, status_code, uid), count(*), min(ts_utc), max(ts_utc) FROM zeek_http WHERE host='79.124.78.197' AND uri LIKE '/index.php%' GROUP BY ALL UNION ALL SELECT 'lan', concat_ws(' | ', id_orig_h, id_resp_h, id_resp_p, service), count(*), min(ts_utc), max(ts_utc) FROM zeek_conn WHERE id_orig_h='172.17.0.99' AND id_resp_h LIKE '172.17.0.%' AND id_resp_h NOT IN ('172.17.0.17','172.17.0.255') GROUP BY ALL UNION ALL SELECT 'rpc', concat_ws(' | ', endpoint, operation), count(*), min(ts_utc), max(ts_utc) FROM zeek_dce_rpc GROUP BY ALL UNION ALL SELECT 'smb', concat_ws(' | ', action, path, name), count(*), min(ts_utc), max(ts_utc) FROM zeek_smb_files GROUP BY ALL ORDER BY k, first LIMIT 45
```

Result (exactly as the agent saw it):

```
k | v | n | first | last
http_c2 | GET | http://79.124.78.197/index.php?id=&subid=qIOuKk7U | 200 | CL3Mpd3ZyngnACZ9d4 | 1 | 2024-09-04 17:35:11.316859+00:00 | 2024-09-04 17:35:11.316859+00:00
http_c2 | POST | http://79.124.78.197/index.php | 200 | CL3Mpd3ZyngnACZ9d4 | 1 | 2024-09-04 17:35:12.356215+00:00 | 2024-09-04 17:35:12.356215+00:00
rpc | epmapper | ept_map | 12 | 2024-09-04 17:34:35.477827+00:00 | 2024-09-04 18:31:52.480772+00:00
rpc | drsuapi | DRSBind | 12 | 2024-09-04 17:34:35.487359+00:00 | 2024-09-04 18:31:52.484883+00:00
rpc | drsuapi | DRSCrackNames | 15 | 2024-09-04 17:34:35.488004+00:00 | 2024-09-04 18:31:52.487239+00:00
rpc | drsuapi | DRSUnbind | 12 | 2024-09-04 17:34:35.489718+00:00 | 2024-09-04 18:31:52.487995+00:00
rpc | samr | SamrConnect5 | 1 | 2024-09-04 17:34:35.491823+00:00 | 2024-09-04 17:34:35.491823+00:00
rpc | samr | SamrEnumerateDomainsInSamServer | 1 | 2024-09-04 17:34:35.492594+00:00 | 2024-09-04 17:34:35.492594+00:00
rpc | samr | SamrLookupDomainInSamServer | 1 | 2024-09-04 17:34:35.493261+00:00 | 2024-09-04 17:34:35.493261+00:00
rpc | samr | SamrOpenDomain | 2 | 2024-09-04 17:34:35.493938+00:00 | 2024-09-04 17:34:35.494763+00:00
rpc | samr | SamrLookupNamesInDomain | 1 | 2024-09-04 17:34:35.495492+00:00 | 2024-09-04 17:34:35.495492+00:00
rpc | samr | SamrOpenUser | 1 | 2024-09-04 17:34:35.496220+00:00 | 2024-09-04 17:34:35.496220+00:00
rpc | samr | SamrQueryInformationUser | 1 | 2024-09-04 17:34:35.497152+00:00 | 2024-09-04 17:34:35.497152+00:00
rpc | samr | SamrQuerySecurityObject | 1 | 2024-09-04 17:34:35.498143+00:00 | 2024-09-04 17:34:35.498143+00:00
rpc | samr | SamrGetGroupsForUser | 1 | 2024-09-04 17:34:35.499194+00:00 | 2024-09-04 17:34:35.499194+00:00
rpc | samr | SamrGetAliasMembership | 1 | 2024-09-04 17:34:35.499914+00:00 | 2024-09-04 17:34:35.499914+00:00
rpc | samr | SamrCloseHandle | 4 | 2024-09-04 17:34:35.500507+00:00 | 2024-09-04 17:34:35.502313+00:00
smb | SMB::FILE_OPEN | \\WIN-CTL9XBQ9Y19\Storage | <share_root> | 1 | 2024-09-04 17:34:37.485791+00:00 | 2024-09-04 17:34:37.485791+00:00
[18 row(s) shown]
```

### Step 8: sql

**Thought:** One more check to get exact totals and times for both suspicious servers, and the first /foots.php requests, before writing the report.

```sql
SELECT 'conn' k, id_resp_h v, count(*) n, min(ts_utc) first, max(ts_utc) last, sum(orig_bytes) ob, sum(resp_bytes) rb FROM zeek_conn WHERE id_orig_h='172.17.0.99' AND id_resp_h IN ('46.254.34.201','79.124.78.197') GROUP BY ALL UNION ALL SELECT 'http', concat_ws(' | ', method, uri, uid, request_body_len, response_body_len, user_agent), 1, ts_utc, ts_utc, NULL, NULL FROM zeek_http WHERE host='79.124.78.197' AND ts_utc < TIMESTAMPTZ '2024-09-04 17:37:00+00' ORDER BY k, first LIMIT 20
```

Result (exactly as the agent saw it):

```
k | v | n | first | last | ob | rb
conn | 46.254.34.201 | 2 | 2024-09-04 17:35:04.635538+00:00 | 2024-09-04 17:35:09.265242+00:00 | 1602 | 668525
conn | 79.124.78.197 | 68 | 2024-09-04 17:35:06.753489+00:00 | 2024-09-04 18:31:52.687836+00:00 | 19065 | 8473
http | POST | /foots.php | C2l6Yv2pzoHWb5oUwg | 94 | 0 | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; WOW64; Trident/7.0; .NET4.0C; .NET4.0E; .NET CLR 2.0.50727; .NET CLR 3.0.30729; .NET CLR 3.5.30729) | 1 | 2024-09-04 17:35:07.211814+00:00 | 2024-09-04 17:35:07.211814+00:00 | NULL | NULL
http | POST | /foots.php | C2l6Yv2pzoHWb5oUwg | 112 | 0 | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; WOW64; Trident/7.0; .NET4.0C; .NET4.0E; .NET CLR 2.0.50727; .NET CLR 3.0.30729; .NET CLR 3.5.30729) | 1 | 2024-09-04 17:35:07.858400+00:00 | 2024-09-04 17:35:07.858400+00:00 | NULL | NULL
http | POST | /foots.php | C2l6Yv2pzoHWb5oUwg | 40 | 0 | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; WOW64; Trident/7.0; .NET4.0C; .NET4.0E; .NET CLR 2.0.50727; .NET CLR 3.0.30729; .NET CLR 3.5.30729) | 1 | 2024-09-04 17:35:08.684142+00:00 | 2024-09-04 17:35:08.684142+00:00 | NULL | NULL
http | GET | /index.php?id=&subid=qIOuKk7U | CL3Mpd3ZyngnACZ9d4 | 0 | 61 | 1 | 2024-09-04 17:35:11.316859+00:00 | 2024-09-04 17:35:11.316859+00:00 | NULL | NULL
http | POST | /index.php | CL3Mpd3ZyngnACZ9d4 | 105 | 1 | 1 | 2024-09-04 17:35:12.356215+00:00 | 2024-09-04 17:35:12.356215+00:00 | NULL | NULL
http | POST | /foots.php | CKbQpPiyQH8M82Qa7 | 40 | 0 | Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; WOW64; Trident/7.0; .NET4.0C; .NET4.0E; .NET CLR 2.0.50727; .NET CLR 3.0.30729; .NET CLR 3.5.30729) | 1 | 2024-09-04 17:36:17.781476+00:00 | 2024-09-04 17:36:17.781476+00:00 | NULL | NULL
[8 row(s) shown]
```

### Step 9: answer

**Thought:** The victim identity, C2 activity and the suspected delivery site are established, so I'll write the report and mark what the pcap cannot show.

## 6. Answer to the user

# Incident report: Koi Loader/Stealer infection on DESKTOP-RNVO9AT

## Executive summary
On **2024-09-04, from about 17:35 UTC**, the Windows host **DESKTOP-RNVO9AT** (172.17.0.99), used by **afletcher** (Andrew Fletcher), communicated with a command-and-control (C2) server at **79.124.78.197** over plain HTTP. Suricata identified the traffic as **Koi Loader / Koi Stealer**.

The traffic was still going at 18:31 UTC, at the end of the capture, so treat the host as **still compromised**.

## Victim details
| Item | Value | Source |
|---|---|---|
| Hostname | DESKTOP-RNVO9AT (DESKTOP-RNVO9AT.bepositive.com) | DHCP, NTLM |
| IP address | 172.17.0.99 | DHCP |
| MAC address | 18:3d:a2:b6:8d:c4 | DHCP |
| Windows user account | `afletcher` (domain BEPOSITIVE) | Kerberos |
| User's full name | Andrew Fletcher | LDAP search base object |

## Timeline (UTC, 2024-09-04)
| Time | Event |
|---|---|
| 17:32:31 | Capture begins |
| 17:35:04 | TLS connection to `www.bellantonicioccolato.it` (46.254.34.201), the suspected delivery site |
| 17:35:06 | First connection to 79.124.78.197:80 |
| 17:35:07 | First `POST /foots.php` |
| 17:35:09 | Second TLS connection to 46.254.34.201, about 461 KB received |
| 17:35:11 | `GET /index.php?id=&subid=qIOuKk7U` |
| 17:35:12 | Alert "Koi Stealer CnC Checkin", then `POST /index.php`, then alert "Koi Loader/Stealer CnC Config Inbound" |
| 17:36 to 18:31 | Continued `POST /foots.php` requests (48 in total, including the first ones) |

## Indicators of compromise
**Confirmed malicious (Suricata alerts and Zeek HTTP):**
- IP: `79.124.78.197`, TCP port 80
- URL: `http://79.124.78.197/foots.php` (POST, repeated)
- URL: `http://79.124.78.197/index.php?id=&subid=qIOuKk7U` (GET, check-in)
- URL: `http://79.124.78.197/index.php` (POST)
- User-Agent on the `/foots.php` requests: `Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 10.0; WOW64; Trident/7.0; .NET4.0C; .NET4.0E; .NET CLR 2.0.50727; .NET CLR 3.0.30729; .NET CLR 3.5.30729)`. This string imitates an old browser and is weak as an indicator on its own.

**Suspected (my inference from timing, no alert):**
- Domain: `www.bellantonicioccolato.it`
- IP: `46.254.34.201`, TCP port 443
- Why: the first connection started about 2 seconds before the first C2 contact. The two connections received about 668 KB in total, and the site is unlike the other TLS server names listed, which are mostly Microsoft and related services. The content is encrypted, so I cannot show that it delivered the malware. It may be a legitimate site that was compromised.

The C2 server was contacted by IP address, so I found no C2 domain.

## Scope
- I saw no connections from the victim to LAN hosts other than the domain controller (172.17.0.17) and the broadcast address. Multicast traffic was not examined as a target.
- Directory and SMB calls to the domain controller appear in the capture, starting before the first C2 contact. I saw nothing that shows they were malicious, but I did not analyse them in depth.
- The capture does not show what data was stolen.

## Recommended actions
1. Isolate DESKTOP-RNVO9AT, preserve memory and disk, then reimage it.
2. Reset the password and revoke sessions for `afletcher`. Also rotate any credentials saved in browsers or applications on that host, since Koi Stealer is an information stealer.
3. Block 79.124.78.197. Block the suspected domain and 46.254.34.201 while you investigate them.
4. Search proxy, DNS and firewall logs for these indicators on other hosts.
5. Review endpoint logs and browser history to find the initial entry point and any persistence.

Confidence: 0.92

Open questions:

- Initial infection vector: how the user reached the malware (email, link, search result or downloaded file) is not shown by the data I reviewed.
- Whether www.bellantonicioccolato.it / 46.254.34.201 delivered the malware cannot be confirmed. The traffic is TLS-encrypted, and the link rests on timing. No URL path is visible.
- I found no DNS lookup for www.bellantonicioccolato.it in the Zeek or Suricata DNS data. The domain-to-IP link comes from the TLS server name. A cached lookup from before the capture is one possible explanation.
- What data was stolen, and how much, cannot be determined. I did not have the decoded contents of the HTTP bodies.
- File names, hashes, processes and persistence on the host need endpoint evidence, which a pcap does not provide.

## 7. Findings checked by code

Each finding's evidence query was re-run on the index; the cited values must appear in its result.

| # | finding | check | detail |
|---|---|---|---|
| 1 | The victim is 172.17.0.99, MAC 18:3d:a2:b6:8d:c4, hostname DESKTOP-RNVO9AT in bepositive.com. | **VERIFIED** | all 4 value(s) found |
| 2 | The Windows user account on 172.17.0.99 is afletcher. | **VERIFIED** | all 2 value(s) found |
| 3 | The user's full name is Andrew Fletcher. | **VERIFIED** | all 1 value(s) found |
| 4 | Suricata flagged Koi Loader/Stealer C2 traffic between 172.17.0.99 and 79.124.78.197 at 17:35:12 UTC. | **VERIFIED** | all 4 value(s) found |
| 5 | The C2 URLs are /foots.php (48 POSTs) and /index.php (a GET check-in with subid=qIOuKk7U, and a POST) on 79.124.78.197. | **VERIFIED** | all 5 value(s) found |
| 6 | The victim made 68 connections to 79.124.78.197 from 17:35:06 to 18:31:52 UTC, and 2 connections to 46.254.34.201 starting at 17:35:04 UTC that received 668525 bytes. | **VERIFIED** | all 4 value(s) found |
| 7 | The suspected delivery domain www.bellantonicioccolato.it resolved to the server 46.254.34.201 in the TLS connections (SNI), just before the first C2 contact. | **VERIFIED** | all 3 value(s) found |

<details><summary>Evidence queries</summary>

1. values: `172.17.0.99`, `18:3d:a2:b6:8d:c4`, `DESKTOP-RNVO9AT`, `bepositive.com`

```sql
SELECT client_addr, mac, host_name, domain FROM zeek_dhcp
```

2. values: `afletcher/BEPOSITIVE.COM`, `krbtgt/BEPOSITIVE.COM`

```sql
SELECT client, service, count(*) AS n FROM zeek_kerberos WHERE id_orig_h='172.17.0.99' AND client LIKE 'afletcher%' GROUP BY ALL ORDER BY client, service
```

3. values: `CN=Andrew Fletcher,CN=Users,DC=bepositive,DC=com`

```sql
SELECT base_object, filter FROM zeek_ldap_search WHERE base_object ILIKE '%fletcher%'
```

4. values: `ET MALWARE Win32/Koi Stealer CnC Checkin (GET)`, `ET ATTACK_RESPONSE Koi Loader/Stealer CnC Config Inbound`, `79.124.78.197`, `172.17.0.99`

```sql
SELECT signature, src_ip, dest_ip, timestamp FROM suricata_alerts WHERE signature ILIKE '%Koi%' ORDER BY timestamp
```

5. values: `/foots.php`, `48`, `/index.php?id=&subid=qIOuKk7U`, `/index.php`, `79.124.78.197`

```sql
SELECT method, host, uri, count(*) AS n, min(ts_utc) AS first, max(ts_utc) AS last FROM zeek_http WHERE host='79.124.78.197' GROUP BY ALL ORDER BY first
```

6. values: `46.254.34.201`, `668525`, `79.124.78.197`, `68`

```sql
SELECT id_resp_h, count(*) AS n, min(ts_utc) AS first, max(ts_utc) AS last, sum(resp_bytes) AS rb FROM zeek_conn WHERE id_orig_h='172.17.0.99' AND id_resp_h IN ('46.254.34.201','79.124.78.197') GROUP BY ALL ORDER BY first
```

7. values: `www.bellantonicioccolato.it`, `46.254.34.201`, `2`

```sql
SELECT server_name, id_resp_h, count(*) AS n, min(ts_utc) AS first FROM zeek_ssl WHERE id_resp_h='46.254.34.201' GROUP BY ALL
```

</details>

## 8. Cost

- identify: $0.0247 (list-price estimate)
- agent: 9 step(s), $1.0065 (list-price estimate)

