"""FTP server that accepts uploads into a scratch folder, for the exfiltration scenario."""
from pyftpdlib.authorizers import DummyAuthorizer
from pyftpdlib.handlers import FTPHandler
from pyftpdlib.servers import FTPServer

auth = DummyAuthorizer()
auth.add_anonymous("/srv/loot", perm="elradfmw")
FTPHandler.authorizer = auth
FTPHandler.passive_ports = range(50000, 50010)
FTPServer(("", 21), FTPHandler).serve_forever()
