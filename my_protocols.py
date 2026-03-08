from scapy.all import UDP, Packet, StrField, bind_layers
import re


class SIP(Packet):
    name = "SIP"
    fields_desc = [StrField("load", "")]

    def is_invite(self):
        return self.load.startswith(b"INVITE")

    def is_200ok(self):
        return b"200 OK" in self.load.split(b"\r\n")[0].upper()

    def is_bye(self):
        return self.load.startswith(b"BYE")

    @property
    def cseq(self):
        res = re.search(rb'(?i)CSeq:\s*\d+\s+([A-Z]+)', self.load)
        return res.group(1).decode().strip() if res else None

    @property
    def call_id(self):
        res = re.search(rb'(?i)Call-ID:\s*(.*)', self.load)
        return res.group(1).decode().strip() if res else None

    @property
    def rtp_port(self):
        res = re.search(rb'm=audio (\d+)', self.load)
        return int(res.group(1)) if res else None


bind_layers(UDP, SIP, dport=5060)
bind_layers(UDP, SIP, sport=5060)
