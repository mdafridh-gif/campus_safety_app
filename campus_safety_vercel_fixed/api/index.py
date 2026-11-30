from urllib.parse import urlsplit, parse_qsl, urlencode
from server import Handler

class handler(Handler):
    def restore_path(self):
        parts=urlsplit(self.path)
        pairs=parse_qsl(parts.query, keep_blank_values=True)
        route=next((v for k,v in pairs if k=="__route"), None)
        if route is not None:
            query=urlencode([(k,v) for k,v in pairs if k!="__route"])
            self.path="/api/"+route.lstrip("/")+("?"+query if query else "")
    def do_GET(self):
        self.restore_path()
        super().do_GET()
    def do_POST(self):
        self.restore_path()
        super().do_POST()
