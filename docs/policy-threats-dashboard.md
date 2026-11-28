# Policy & Threats dashboard

Open **Dashboards → NGFW → NGFW | Policy & Threats**. Use the top-right time picker to change the window, then hover any graph for counts and time. Use the original records farther down to verify the client, interface, rule or proxy result. Start with a narrow range when tracing one request.

| View | What it measures |
| --- | --- |
| Firewall decisions | The action field in OPNsense filterlog, split into logged passes and blocks. Rules without logging aren't represented. |
| Unbound DNS outcomes | DNS query records, NOERROR replies, NXDOMAIN replies, and selected resolver errors. Replies are counted separately from request records. NOERROR does not imply an answer was present or that a website was allowed. |
| Squid policy outcomes | Successful HTTP requests, policy denials logged as TCP_DENIED/403, and successful CONNECT tunnel setup, reported separately. CONNECT success does not prove the later proxied request was permitted. |
| Suricata signature alerts | Recognized EVE alert or fast-log signature records only. No active signature was validated when the graphs were built. An empty result does not establish that the network was inspected or that threats were blocked. |
| Suricata passive protocols | Classified EVE flows by app_proto. These are observed protocols, not alerts or prevention outcomes. |

The top cards count records in the selected dashboard window. The charts show rolling five-minute counts at successive samples; don't add the chart samples to estimate a total. Unmatched streams stay missing rather than displaying an invented zero.
