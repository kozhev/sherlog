# Sherlog ask: run `20261205T163625Z-5790c0`

## 1. The user's request

> This Security log was exported from one of our domain controllers after our SIEM fired an alert. What happened? Which account did it, on which machine, and when? How serious is it and what should we do?

Files given:

- `input/3-evtx-dcsync/dc-security.evtx` (69,632 bytes, evtx)

## 2. What each file is (identify, before the directive is used)

- `dc-security.evtx` → **eventlog.windows.evtx.security**: Windows Security event log (EVTX), Microsoft-Windows-Security-Auditing event 4662 from DC1.insecurebank.local (confidence 0.99, after checks 0.99)

## 4. Index built from the files

| table | rows | produced by |
|---|---:|---|
| `evtx_events` | 3 | every EVTX record (evtx library); event_data JSON |
| `hayabusa_detections` | 3 | Hayabusa DFIR timeline (Sigma rules) |

Tools: zeek_image=`zeek/zeek@sha256:3e411089767bdcb3c5e6c07c1326d8bbad95a7a5515c7fc345ca48373ca66366`, suricata_image=`jasonish/suricata@sha256:d5a3a1785299ab40918d465e54fedf8e3afeeedba76bb64b0cc74dbc20bda2c3`, suricata_rules_sha256=`1fb66953efe69d34069f8164d75cd80649516cb9313b0b0750c3fd77f72319c6`, hayabusa_binary=`.tools/hayabusa/hayabusa-4.4.0-lin-x64-musl`, hayabusa_sha256=`71d513347c53ac21a84285a6de31e6a8dc6779ec326ac7835299e2c953b5e2ae`

## 5. Agent steps (sonnet)

### Step 1: sql

**Thought:** Also read the Hayabusa detections.

```sql
SELECT RecordID, Timestamp, RuleTitle, Level, Computer, EventID, Details, ExtraFieldInfo FROM hayabusa_detections ORDER BY RecordID
```

Result (exactly as the agent saw it):

```
RecordID | Timestamp | RuleTitle | Level | Computer | EventID | Details | ExtraFieldInfo
202791 | 2019-05-08 02:10:43.487217+00:00 | Active Directory Replication from Non Machine Account - DcSync Indicator | med | DC1.insecurebank.local | 4662 | {'User': 'Administrator', 'ObjSvr': 'DS', 'ObjName': '%{c6faf700-bfe4-452a-a766-424f84c29583}', 'OpType': 'Object Access', 'HID': '0x0', 'LID': '0x40c6511'} | {'AccessList': '%%7688', 'AccessMask': '0x100', 'AdditionalInfo2': '', 'AdditionalInfo': '-', 'ObjectType': '%{19195a5b-6da0-11d0-afd3-00c04fd930c9}', 'Properties': '%%7688\r\n\t\t{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}\r\n\t{19195a5b-6da0-11d0-afd3-00c04fd930c9}', 'SubjectDomainName': 'insecurebank'...[cut, 367 chars]
202792 | 2019-05-08 02:10:43.487217+00:00 | Active Directory Replication from Non Machine Account - DcSync Indicator | med | DC1.insecurebank.local | 4662 | {'User': 'Administrator', 'ObjSvr': 'DS', 'ObjName': '%{c6faf700-bfe4-452a-a766-424f84c29583}', 'OpType': 'Object Access', 'HID': '0x0', 'LID': '0x40c6511'} | {'AccessList': '%%7688', 'AccessMask': '0x100', 'AdditionalInfo2': '', 'AdditionalInfo': '-', 'ObjectType': '%{19195a5b-6da0-11d0-afd3-00c04fd930c9}', 'Properties': '%%7688\r\n\t\t{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}\r\n\t{19195a5b-6da0-11d0-afd3-00c04fd930c9}', 'SubjectDomainName': 'insecurebank'...[cut, 367 chars]
202793 | 2019-05-08 02:10:43.487217+00:00 | Active Directory Replication from Non Machine Account - DcSync Indicator | med | DC1.insecurebank.local | 4662 | {'User': 'Administrator', 'ObjSvr': 'DS', 'ObjName': '%{c6faf700-bfe4-452a-a766-424f84c29583}', 'OpType': 'Object Access', 'HID': '0x0', 'LID': '0x40c6511'} | {'AccessList': '%%7688', 'AccessMask': '0x100', 'AdditionalInfo2': '', 'AdditionalInfo': '-', 'ObjectType': '%{19195a5b-6da0-11d0-afd3-00c04fd930c9}', 'Properties': '%%7688\r\n\t\t{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}\r\n\t{19195a5b-6da0-11d0-afd3-00c04fd930c9}', 'SubjectDomainName': 'insecurebank'...[cut, 367 chars]
[3 row(s) shown; 3 long cell(s) cut]
```

### Step 2: sql

**Thought:** Read the full raw event data to see the GUIDs, subject SID and logon ID that the Hayabusa output truncated.

```sql
SELECT record_id, ts_utc, computer, event_id, json_extract_string(event_data,'$.SubjectUserSid') sid, json_extract_string(event_data,'$.SubjectUserName') usr, json_extract_string(event_data,'$.SubjectDomainName') dom, json_extract_string(event_data,'$.SubjectLogonId') logon_id, json_extract_string(event_data,'$.ObjectName') obj, json_extract_string(event_data,'$.AccessMask') mask, json_extract_string(event_data,'$.Properties') props FROM evtx_events ORDER BY record_id
```

Result (exactly as the agent saw it):

```
record_id | ts_utc | computer | event_id | sid | usr | dom | logon_id | obj | mask | props
1 | 2019-05-08 02:10:43.487217+00:00 | DC1.insecurebank.local | 4662 | S-1-5-21-738609754-2819869699-4189121830-500 | Administrator | insecurebank | 0x40c6511 | %{c6faf700-bfe4-452a-a766-424f84c29583} | 0x100 | %%7688\r\n		{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}\r\n	{19195a5b-6da0-11d0-afd3-00c04fd930c9}\r\n
2 | 2019-05-08 02:10:43.487217+00:00 | DC1.insecurebank.local | 4662 | S-1-5-21-738609754-2819869699-4189121830-500 | Administrator | insecurebank | 0x40c6511 | %{c6faf700-bfe4-452a-a766-424f84c29583} | 0x100 | %%7688\r\n		{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}\r\n	{19195a5b-6da0-11d0-afd3-00c04fd930c9}\r\n
3 | 2019-05-08 02:10:43.487217+00:00 | DC1.insecurebank.local | 4662 | S-1-5-21-738609754-2819869699-4189121830-500 | Administrator | insecurebank | 0x40c6511 | %{c6faf700-bfe4-452a-a766-424f84c29583} | 0x100 | %%7688\r\n		{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}\r\n	{19195a5b-6da0-11d0-afd3-00c04fd930c9}\r\n
[3 row(s) shown]
```

### Step 3: answer

**Thought:** The three events and detections are fully reviewed and the log holds nothing else, so I can answer.

## 6. Answer to the user

## What happened
The log is consistent with a **DCSync attack**: an account used Active Directory replication rights, which normally only domain controllers use, to request directory data. DCSync is used to pull password hashes out of AD without running code on the DC's disk.

- **Account:** `insecurebank\Administrator`, SID `S-1-5-21-738609754-2819869699-4189121830-500`. RID 500 is the built-in domain Administrator.
- **Machine:** the events were recorded on `DC1.insecurebank.local`, the DC that received the request. **The machine the request came from is not in this log.**
- **When:** **2019-05-08 02:10:43.487217 UTC**, the timestamp of all three events.
- **Logon session:** `0x40c6511`.

## Evidence
- `evtx_events` holds three events, all ID 4662, with access mask `0x100` (control access) on the same object, `{c6faf700-bfe4-452a-a766-424f84c29583}`.
- Two request right `{1131f6aa-9c07-11d1-f79f-00c04fc2dcd2}` and one requests `{1131f6ad-9c07-11d1-f79f-00c04fc2dcd2}`.
- From general AD knowledge, not from the index, these are **DS-Replication-Get-Changes** and **DS-Replication-Get-Changes-All**. The second covers secret data such as password hashes. The object type `{19195a5b-6da0-11d0-afd3-00c04fd930c9}` is the domain object class (domainDNS).
- `hayabusa_detections` flagged all three as "Active Directory Replication from Non Machine Account - DcSync Indicator".

## How serious
**Treat it as critical: assume full domain compromise until you can show otherwise.** The rule itself rates it only `med`; the higher rating is my judgement.
- The account is the built-in Administrator, so whoever used it already had very high privileges.
- If replication succeeded, any account's password hash may have been taken, including `krbtgt`. That would allow forged Kerberos tickets (Golden Ticket).

**Limits:** these events show replication rights being exercised. They do not show which accounts or how much data were returned. I also did not verify from the indexed fields whether each event was an audit success or failure. They cannot tell an attacker from an administrator or tool deliberately using this account. Confirm quickly whether any authorised activity (migration, password audit, sync tool, red team test) was running then.

The event date is 2019. If your SIEM alert is recent, check that this is the right export and that the DC clock was correct.

## What to do
**Now**
1. Start incident response. Preserve the full Security logs from every DC, plus network and endpoint data, before they roll over.
2. Find the source: look for event 4624 on DC1 with Logon ID `0x40c6511` to get the source IP, workstation and logon type. Check 4672 for the same session.
3. Isolate that source host and collect memory and disk.
4. Make sure you have another controlled admin account, then reset the Administrator password and end its sessions. Disable it if your operations allow.

**Containment and recovery**

5. Reset `krbtgt` **twice**, allowing replication and the maximum ticket lifetime between resets.
6. Reset privileged and service account passwords, and plan a domain-wide reset. Include DC machine accounts, trust keys and the DSRM password.
7. Review who holds replication rights on the domain root and remove anything unexpected.

**Hunt and harden**

8. Look for earlier compromise (how the Administrator credential was obtained) and later activity: new accounts, group changes, new services or tasks, unusual Kerberos tickets and lateral movement.
9. Alert on directory replication requests from any address that is not a DC. Restrict use of the built-in Administrator and adopt tiered administration.

Confidence: 0.88

Open questions:

- Source host and IP of the replication request: 4662 does not record them, and the log holds no logon events. Look for 4624 with Logon ID 0x40c6511.
- How the Administrator credential was obtained, and what happened before or after: the file contains only three events from one instant.
- Which accounts or secrets were actually returned: not recorded in these events.
- Whether each event was an audit success or failure: not verified from the indexed fields. Check the Keywords field in the original log.
- Whether this was authorised activity (admin tool, audit or test): this needs confirmation from your team.
- Which tool was used: nothing in these events identifies it.

## 7. Findings checked by code

Each finding's evidence query was re-run on the index; the cited values must appear in its result.

| # | finding | check | detail |
|---|---|---|---|
| 1 | DC1.insecurebank.local recorded three 4662 events at 2019-05-08 02:10:43 UTC for insecurebank\Administrator (RID 500), logon ID 0x40c6511, access mask 0x100. | **VERIFIED** | all 9 value(s) found |
| 2 | The requested rights were GUID 1131f6aa-9c07-11d1-f79f-00c04fc2dcd2 (two events) and 1131f6ad-9c07-11d1-f79f-00c04fc2dcd2 (one event), the directory replication rights associated with DCSync. | **VERIFIED** | all 4 value(s) found |
| 3 | Hayabusa flagged all three events as a DCSync indicator, at level med. | **VERIFIED** | all 3 value(s) found |

<details><summary>Evidence queries</summary>

1. values: `DC1.insecurebank.local`, `4662`, `2019-05-08 02:10:43`, `insecurebank`, `Administrator`, `S-1-5-21-738609754-2819869699-4189121830-500`, `0x40c6511`, `0x100`, `3`

```sql
SELECT computer, event_id, strftime(ts_utc AT TIME ZONE 'UTC', '%Y-%m-%d %H:%M:%S') AS time_utc, json_extract_string(event_data,'$.SubjectDomainName') AS dom, json_extract_string(event_data,'$.SubjectUserName') AS usr, json_extract_string(event_data,'$.SubjectUserSid') AS sid, json_extract_string(event_data,'$.SubjectLogonId') AS logon_id, json_extract_string(event_data,'$.AccessMask') AS mask, count(*) AS n FROM evtx_events GROUP BY ALL
```

2. values: `1131f6aa-9c07-11d1-f79f-00c04fc2dcd2`, `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`, `2`, `1`

```sql
SELECT regexp_extract(json_extract_string(event_data,'$.Properties'), '1131f6a[a-f0-9]-[a-f0-9-]+') AS right_guid, count(*) AS n FROM evtx_events GROUP BY 1 ORDER BY 1
```

3. values: `Active Directory Replication from Non Machine Account - DcSync Indicator`, `med`, `3`

```sql
SELECT RuleTitle, Level, count(*) AS n FROM hayabusa_detections GROUP BY ALL
```

</details>

## 8. Cost

- identify: $0.0187 (list-price estimate)
- agent: 3 step(s), $0.0816 (list-price estimate)

