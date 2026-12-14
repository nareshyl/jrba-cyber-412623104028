# sec_utils.py – six starter bugs

| # | Function | What goes wrong | Cause in the code | Fix | How I found it |
|---:|---|---|---|---|---|
| 1 | parse_syslog_ts | A padded one-digit day raises `ValueError`. | Splitting on one literal space produces an extra empty field. | Use whitespace splitting so repeated spaces collapse. | Regression test with `Nov  8 02:10:03`. |
| 2 | is_private_ip | `100.64.0.1` is incorrectly treated as private. | `startswith("10")` also matches unrelated addresses beginning with 10. | Check membership in the three exact RFC 1918 networks with `ipaddress`. | Compared shared-carrier address with 172.31.5.1. |
| 3 | defang | Only the first dot is defanged. | `replace` was limited to one occurrence. | Replace every dot. | Expected the hostname's every label separator to become `[.]`. |
| 4 | shannon_entropy | Entropy is too small; `ab` returns 0.30 rather than 1.0. | The formula uses log base 10 instead of base 2. | Use `math.log2`. | Checked the documented `ab` and `abcd` examples. |
| 5 | roundup | Values such as 4.02 round down to 4.0. | Python `round` uses nearest rounding rather than CVSS Roundup. | Use a ceiling operation at one decimal precision, with a tiny floating-point tolerance. | Tested 4.02, 4.0 and 7.51 against the PDF examples. |
| 6 | cvss_severity | Score 9.0 is incorrectly labelled High. | Critical threshold comparison includes 9.0 in High. | Make High strictly below 9.0; 9.0 and above is Critical. | Boundary tests at 8.9 and 9.0. |
