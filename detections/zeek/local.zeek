##! Shadow Zeek: the parts of Security Onion's default policy that our records rely on, plus our detections.
@load protocols/ssh/software
@load protocols/ssh/detect-bruteforcing
@load protocols/http/software
@load protocols/http/detect-sql-injection
@load protocols/ftp/detect
@load frameworks/files/hash-all-files
@load policy/protocols/conn/community-id-logging
@load policy/frameworks/notice/community-id
@load ./naseej
redef LogAscii::use_json = T;
