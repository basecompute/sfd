---
id: rb-exfiltration
title: Suspected data exfiltration
finding_types: [security.suspected_data_exfiltration]
packs: [network-security]
tags: [exfiltration]
---
# Suspected data exfiltration

1. Identify the destination: owner, ASN, whether it is a sanctioned backup or SaaS target.
2. Check the asset inventory: is the source a backup server or a data store?
3. Compare with the same time on earlier days and with change records.
4. If the destination is unknown and the source holds sensitive data, isolate the host and open an incident.
