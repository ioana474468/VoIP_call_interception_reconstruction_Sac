from scapy.all import conf, get_if_hwaddr
from scapy.all import UDP, RTP, sniff, bind_layers, split_layers
from my_protocols import SIP
from threading import Thread
from time import time, sleep
from audioop import alaw2lin, add
from datetime import datetime
import wave


def initialize_call_data():
    return {
        "active": False,
        "finishing": False,
        "call_id": None,
        "ports": set(),
        "streams": {},
        "start_ts": {},
        "last_pkt_time": None,
        "payload_type": 8
    }


def audio_processing():
    streams = call_data["streams"]
    if not streams:
        return

    processed_streams = []
    min_ts = min(call_data["start_ts"].values())
    for ssrc in streams.keys():
        payloads = streams[ssrc]
        sorted_seqs = sorted(payloads.keys())

        offset_seconds = call_data["start_ts"][ssrc] - min_ts
        offset_bytes = int(8000*offset_seconds)
        audio_buffer = [b'\xd5' * offset_bytes]
        for i in range(sorted_seqs[0], sorted_seqs[-1] + 1):
            if i in payloads:
                audio_buffer.append(payloads[i])
            else:
                audio_buffer.append(b'\xd5' * 160)

        raw_pcma = b"".join(audio_buffer)
        linear_pcm = alaw2lin(raw_pcma, 2)
        processed_streams.append(linear_pcm)

    max_len = max(len(s) for s in processed_streams)
    mixed_audio = b'\x00' * max_len
    for stream in processed_streams:
        padded_stream = stream.ljust(max_len, b'\x00')
        mixed_audio = add(mixed_audio, padded_stream, 2)

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"intercepted_calls/{timestamp}.wav"
    with wave.open(filename, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(mixed_audio)

    print(f"Call saved as {filename}")


def finish_call():
    call_data["finishing"] = True
    sleep(1.5)
    call_data["active"] = False

    try:
        audio_processing()
    finally:
        for port in call_data["ports"]:
            split_layers(UDP, RTP, dport=port)
        call_data.update(initialize_call_data())


def rtp_watchdog():
    while call_data["active"]:
        sleep(2)
        if call_data["finishing"]:
            return

        silence_duration = time() - call_data["last_pkt_time"]
        if silence_duration > 15:
            Thread(target=finish_call, daemon=True).start()
            print("Call timed out")
            return


def packet_processing(pkt):
    # SIP (class) vs "SIP" (string)
    if pkt.haslayer(SIP):
        sip = pkt[SIP]

        if sip.is_invite() and not call_data["active"]:
            call_data["active"] = True
            call_data["call_id"] = sip.call_id
            call_data["ports"].add(sip.rtp_port)
            call_data["last_pkt_time"] = time()
            Thread(target=rtp_watchdog, daemon=True).start()
            print("Call detected")

        elif sip.call_id == call_data["call_id"] and not call_data["finishing"]:
            if sip.is_200ok() and sip.cseq == "INVITE":
                call_data["ports"].add(sip.rtp_port)
                for port in call_data["ports"]:
                    bind_layers(UDP, RTP, dport=port)
                print("Recording...")

            elif sip.is_bye():
                Thread(target=finish_call,
                       daemon=True).start()
                print("Call Ended")

    elif call_data["active"] and pkt.haslayer(RTP):
        if pkt[UDP].dport in call_data["ports"] and pkt[UDP].sport in call_data["ports"]:
            rtp = pkt[RTP]
            if rtp.payload_type != call_data["payload_type"]:
                return

            ssrc = rtp.sourcesync
            if ssrc not in call_data["streams"]:
                call_data["streams"][ssrc] = {}
                call_data["start_ts"][ssrc] = pkt.time
            call_data["streams"][ssrc][rtp.sequence] = rtp.payload.load
            call_data["last_pkt_time"] = pkt.time


my_mac = get_if_hwaddr(conf.iface)
call_data = initialize_call_data()
try:
    sniff(filter=f"udp and ether dst {my_mac}",
          prn=packet_processing, store=False)
except Exception as e:
    print(f"An unexpected error occurred: {e}")
