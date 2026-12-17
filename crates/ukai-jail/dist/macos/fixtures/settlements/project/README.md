# Settlement reports

Run `node bin/report.cjs < events.json` to print the monthly totals as a JSON array.
The input is an array of webhook deliveries, sometimes retried or out of order.
All event IDs are strings. Repeat deliveries of an ID are identical. Count each
event ID only once across a batch. Only settled events affect the report.
A charge adds its positive integer cents and a refund subtracts them.
Use the UTC month of each event's ISO timestamp, including timestamps with offsets.
Return one row per (month, currency), sorted ascending by month, then currency.
Keep rows whose sum is zero. Never modify the caller's array or its records.
The supported input is valid data and the totals fit into safe integers.

Use Node 22. No dependencies or network are needed. Run `node --test`.
