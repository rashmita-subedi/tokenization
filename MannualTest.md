
Window 1 (Git Bash, in Tokenization):
e2e/run-e2e.sh --keep
You don't need to rebuild, since the jars are already built. Wait for Press Ctrl+C here to stop everything. Then leave this window alone, or minimise it.

Window 2:
source e2e/work/manual.env
c "$SCB/v4/customer/registration" "$(reg 9841234567)"


Run source again after every restart, because each run creates new keys and certificates.

In window 2 (Git Bash, after source e2e/work/manual.env), register the same person at both banks, typing the number differently at NIC:

c "$SCB/v4/customer/registration" "$(reg 9841234567)"
c "$NIC/v4/customer/registration" "$(reg '+977 984-123-4567')"

Both should end with [HTTP 200], and each response shows the real number 9841234567. That's what the bank's own client gets back.

Then see what Central received:

c "$CENTRAL/__received" | grep -o '"customerNumber":"[0-9]*"'

You should get two identical lines with a token, not the real number, for example:

"customerNumber":"9837128470"
"customerNumber":"9837128470"

The first line came from SCB and the second from NIC. Same value means Central sees one person at two banks.

Check that Central never saw the real number:

c "$CENTRAL/__received" | grep -c 9841234567

This should print 0.

Optional: ask each bank's agent directly:

c "$SCB/agent/tokenize" '{"type":"MOBILE","value":"9841234567"}' "Authorization: Bearer $AGENT_TOKENIZE_KEY"
c "$NIC/agent/tokenize" '{"type":"MOBILE","value":"9841234567"}' "Authorization: Bearer $AGENT_TOKENIZE_KEY"

Both should return the same {"token":"..."}.

Optional: check the broker's registry:

sqlite3 -readonly -header "$WORK/broker/data/registry.db" 'select token, issued_by from token_registry'

The token should appear once, with issued_by = SCB. The broker made it when SCB asked first and gave NIC the same one. If you get sqlite3: command not found, skip this check; the earlier ones already prove it.

For contrast, a different person gets a different token:

c "$SCB/v4/customer/registration" "$(reg 9847654321)" > /dev/null
c "$CENTRAL/__received" | grep -o '"customerNumber":"[0-9]*"'

The new third line will be a different value.

If you see one token that matches across both banks and the real number never appears at Central, cross-bank matching works.




Tested Example :
Verified sucess for tokenization(Cross Banking Case)


PS C:\Users\User\projects\Tokenization\foneloan-token-broker-java>   cd C:\Users\User\projects\Tokenization
PS C:\Users\User\projects\Tokenization>   & "C:\Program Files\Git\bin\bash.exe"

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$   source e2e/work/manual.env
c "$SCB/v4/customer/registration" "$(reg 9841234567)"
bash: e2e/work/manual.env: No such file or directory
ERROR: Invalid Argument/Option - '9841234567'.
Type "REG /?" for usage.
bash: c: command not found

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$ source e2e/work/manual.env

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$   source e2e/work/manual.env
c "$SCB/v4/customer/registration" "$(reg 9841234567)"
[TLS REFUSED] java.net.ConnectException

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$ c "$SCB/v4/customer/registration" "$(reg 9841234567)"
[TLS REFUSED] java.net.ConnectException

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$   source e2e/work/manual.env
c "$SCB/v4/customer/registration" "$(reg 9841234567)"
{"statusCode":200,"message":"ok","data":{"customerNumber":"9841234567","bankCode":"NARBNPKA","firstName":"Ram","lastName":"Sharma","accountNumber":"22334455436","email":"ram@example.com","channel":"MOBILE_BANKING"}}
[HTTP 200]

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$ c "$SCB/v4/customer/registration" "$(reg 9841234568)"
{"statusCode":200,"message":"ok","data":{"customerNumber":"9841234568","bankCode":"NARBNPKA","firstName":"Ram","lastName":"Sharma","accountNumber":"22334455436","email":"ram@example.com","channel":"MOBILE_BANKING"}}
[HTTP 200]

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$ c "$NIC/v4/customer/registration" "$(reg '+977 984-123-4568')"
{"statusCode":200,"message":"ok","data":{"customerNumber":"+977 984-123-4568","bankCode":"NARBNPKA","firstName":"Ram","lastName":"Sharma","accountNumber":"22334455436","email":"ram@example.com","channel":"MOBILE_BANKING"}}
[HTTP 200]

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$ c "$CENTRAL/__received" | grep -o '"customerNumber":"[0-9]*"'
"customerNumber":"9689750299"
"customerNumber":"9682122434"
"customerNumber":"9682122434"

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$ c "$CENTRAL/__received" | grep -c 9841234568
0

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$ c "$SCB/agent/tokenize" '{"type":"MOBILE","value":"9841234567"}' "Authorization: Bearer $AGENT_TOKENIZE_KEY"
{"token":"9689750299"}
[HTTP 200]

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$ c "$NIC/agent/tokenize" '{"type":"MOBILE","value":"9841234567"}' "Authorization: Bearer $AGENT_TOKENIZE_KEY"
{"token":"9689750299"}
[HTTP 200]

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$ sqlite3 -readonly -header "$WORK/broker/data/registry.db" 'select token, issued_by from token_registry'
token|issued_by
9689750299|SCB
9682122434|SCB

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$  c "$SCB/v4/customer/registration" "$(reg 9847654321)" > /dev/null

User@Rashmita-Subedi-FL-Engi MINGW64 ~/projects/Tokenization
$ c "$CENTRAL/__received" | grep -o '"customerNumber":"[0-9]*"'
"customerNumber":"9689750299"
"customerNumber":"9682122434"
"customerNumber":"9682122434"
"customerNumber":"9856490285"