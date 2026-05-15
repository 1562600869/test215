#!/usr/bin/env python3
import sys
import socket
import struct
import threading
import time
import collections
import argparse
import random
from typing import Dict, List, Tuple, Optional, Any

DNS_PORT = 53
UPSTREAM_DNS = ('8.8.8.8', DNS_PORT)
UDP_BUFFER_SIZE = 512
MAX_TCP_BUFFER = 65535

QCLASS_IN = 1
QTYPE_A = 1
QTYPE_NS = 2
QTYPE_CNAME = 5
QTYPE_SOA = 6
QTYPE_MX = 15
QTYPE_TXT = 16
QTYPE_AAAA = 28

QTYPE_NAMES = {
    QTYPE_A: 'A',
    QTYPE_NS: 'NS',
    QTYPE_CNAME: 'CNAME',
    QTYPE_SOA: 'SOA',
    QTYPE_MX: 'MX',
    QTYPE_TXT: 'TXT',
    QTYPE_AAAA: 'AAAA'
}

QCLASS_NAMES = {
    QCLASS_IN: 'IN'
}


class DNSHeader:
    def __init__(self):
        self.id = 0
        self.qr = 0
        self.opcode = 0
        self.aa = 0
        self.tc = 0
        self.rd = 1
        self.ra = 0
        self.z = 0
        self.rcode = 0
        self.qdcount = 0
        self.ancount = 0
        self.nscount = 0
        self.arcount = 0

    def pack(self) -> bytes:
        flags = (self.qr << 15) | (self.opcode << 11) | (self.aa << 10) | \
                (self.tc << 9) | (self.rd << 8) | (self.ra << 7) | \
                (self.z << 4) | self.rcode
        return struct.pack('!HHHHHH', self.id, flags, self.qdcount,
                           self.ancount, self.nscount, self.arcount)

    @classmethod
    def unpack(cls, data: bytes, offset: int = 0) -> Tuple['DNSHeader', int]:
        header = cls()
        header.id, flags, header.qdcount, header.ancount, \
            header.nscount, header.arcount = struct.unpack_from('!HHHHHH', data, offset)
        header.qr = (flags >> 15) & 1
        header.opcode = (flags >> 11) & 15
        header.aa = (flags >> 10) & 1
        header.tc = (flags >> 9) & 1
        header.rd = (flags >> 8) & 1
        header.ra = (flags >> 7) & 1
        header.z = (flags >> 4) & 7
        header.rcode = flags & 15
        return header, offset + 12

    def __str__(self) -> str:
        return f'DNSHeader(id={self.id}, qr={self.qr}, opcode={self.opcode}, ' \
               f'aa={self.aa}, tc={self.tc}, rd={self.rd}, ra={self.ra}, ' \
               f'rcode={self.rcode}, qd={self.qdcount}, an={self.ancount}, ' \
               f'ns={self.nscount}, ar={self.arcount})'


MAX_POINTER_JUMPS = 5

class DNSPointerLimitError(Exception):
    pass

def decode_domain_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels = []
    original_offset = offset
    jumped = False
    pointer_jumps = 0
    while True:
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if (length & 0xC0) == 0xC0:
            pointer_jumps += 1
            if pointer_jumps > MAX_POINTER_JUMPS:
                raise DNSPointerLimitError(f"Exceeded maximum pointer jumps ({MAX_POINTER_JUMPS})")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                original_offset = offset + 2
            offset = pointer
            jumped = True
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode('ascii'))
        offset += length
    final_offset = original_offset if jumped else offset
    return '.'.join(labels), final_offset


def encode_domain_name(domain: str) -> bytes:
    parts = domain.rstrip('.').split('.')
    result = b''
    for part in parts:
        result += bytes([len(part)]) + part.encode('ascii')
    result += b'\x00'
    return result


class DNSQuestion:
    def __init__(self, qname: str = '', qtype: int = QTYPE_A, qclass: int = QCLASS_IN):
        self.qname = qname
        self.qtype = qtype
        self.qclass = qclass

    def pack(self) -> bytes:
        return encode_domain_name(self.qname) + struct.pack('!HH', self.qtype, self.qclass)

    @classmethod
    def unpack(cls, data: bytes, offset: int) -> Tuple['DNSQuestion', int]:
        q = cls()
        q.qname, offset = decode_domain_name(data, offset)
        q.qtype, q.qclass = struct.unpack_from('!HH', data, offset)
        return q, offset + 4

    def __str__(self) -> str:
        qtype_name = QTYPE_NAMES.get(self.qtype, str(self.qtype))
        qclass_name = QCLASS_NAMES.get(self.qclass, str(self.qclass))
        return f'DNSQuestion(qname={self.qname}, qtype={qtype_name}, qclass={qclass_name})'

    def get_key(self) -> Tuple[str, int, int]:
        return (self.qname.lower(), self.qtype, self.qclass)


class DNSRecord:
    def __init__(self):
        self.name = ''
        self.rtype = 0
        self.rclass = 0
        self.ttl = 0
        self.rdlength = 0
        self.rdata = b''
        self.parsed_rdata = None

    def parse_rdata(self, data: bytes, offset: int):
        self.rdlength = struct.unpack_from('!H', data, offset)[0]
        offset += 2
        self.rdata = data[offset:offset + self.rdlength]
        self._parse_rdata_content(data, offset)
        return offset + self.rdlength

    def _parse_rdata_content(self, data: bytes, offset: int):
        if self.rtype == QTYPE_A:
            self.parsed_rdata = socket.inet_ntop(socket.AF_INET, self.rdata)
        elif self.rtype == QTYPE_AAAA:
            self.parsed_rdata = socket.inet_ntop(socket.AF_INET6, self.rdata)
        elif self.rtype == QTYPE_CNAME or self.rtype == QTYPE_NS:
            self.parsed_rdata, _ = decode_domain_name(data, offset)
        elif self.rtype == QTYPE_MX:
            preference = struct.unpack_from('!H', data, offset)[0]
            exchange, _ = decode_domain_name(data, offset + 2)
            self.parsed_rdata = f'{preference} {exchange}'
        elif self.rtype == QTYPE_TXT:
            txt_parts = []
            txt_offset = 0
            while txt_offset < len(self.rdata):
                l = self.rdata[txt_offset]
                txt_offset += 1
                txt_parts.append(self.rdata[txt_offset:txt_offset + l].decode('utf-8', errors='replace'))
                txt_offset += l
            self.parsed_rdata = ' '.join(txt_parts)
        elif self.rtype == QTYPE_SOA:
            mname, end = decode_domain_name(data, offset)
            rname, end = decode_domain_name(data, end)
            serial, refresh, retry, expire, minimum = struct.unpack_from('!IIIII', data, end)
            self.parsed_rdata = f'{mname} {rname} {serial} {refresh} {retry} {expire} {minimum}'
        else:
            self.parsed_rdata = self.rdata.hex()

    @classmethod
    def unpack(cls, data: bytes, offset: int) -> Tuple['DNSRecord', int]:
        rec = cls()
        rec.name, offset = decode_domain_name(data, offset)
        rec.rtype, rec.rclass, rec.ttl = struct.unpack_from('!HHI', data, offset)
        offset += 8
        offset = rec.parse_rdata(data, offset)
        return rec, offset

    def __str__(self) -> str:
        rtype_name = QTYPE_NAMES.get(self.rtype, str(self.rtype))
        return f'DNSRecord(name={self.name}, type={rtype_name}, ttl={self.ttl}, data={self.parsed_rdata})'


class DNSMessage:
    def __init__(self):
        self.header = DNSHeader()
        self.questions: List[DNSQuestion] = []
        self.answers: List[DNSRecord] = []
        self.authority: List[DNSRecord] = []
        self.additional: List[DNSRecord] = []

    def pack(self) -> bytes:
        self.header.qdcount = len(self.questions)
        self.header.ancount = len(self.answers)
        self.header.nscount = len(self.authority)
        self.header.arcount = len(self.additional)
        result = self.header.pack()
        for q in self.questions:
            result += q.pack()
        return result

    @classmethod
    def unpack(cls, data: bytes) -> 'DNSMessage':
        msg = cls()
        offset = 0
        msg.header, offset = DNSHeader.unpack(data, offset)
        for _ in range(msg.header.qdcount):
            q, offset = DNSQuestion.unpack(data, offset)
            msg.questions.append(q)
        for _ in range(msg.header.ancount):
            rec, offset = DNSRecord.unpack(data, offset)
            msg.answers.append(rec)
        for _ in range(msg.header.nscount):
            rec, offset = DNSRecord.unpack(data, offset)
            msg.authority.append(rec)
        for _ in range(msg.header.arcount):
            rec, offset = DNSRecord.unpack(data, offset)
            msg.additional.append(rec)
        return msg

    def __str__(self) -> str:
        parts = [str(self.header)]
        parts.append('Questions:')
        for q in self.questions:
            parts.append(f'  {q}')
        parts.append('Answers:')
        for a in self.answers:
            parts.append(f'  {a}')
        parts.append('Authority:')
        for a in self.authority:
            parts.append(f'  {a}')
        parts.append('Additional:')
        for a in self.additional:
            parts.append(f'  {a}')
        return '\n'.join(parts)


def build_query(qname: str, qtype: int = QTYPE_A) -> DNSMessage:
    msg = DNSMessage()
    msg.header.id = random.randint(0, 65535)
    msg.header.rd = 1
    msg.questions.append(DNSQuestion(qname, qtype, QCLASS_IN))
    return msg


def send_query_udp(query: DNSMessage, server: Tuple[str, int]) -> DNSMessage:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5.0)
    try:
        sock.sendto(query.pack(), server)
        response, _ = sock.recvfrom(UDP_BUFFER_SIZE)
        return DNSMessage.unpack(response)
    finally:
        sock.close()


def send_query_tcp(query: DNSMessage, server: Tuple[str, int]) -> DNSMessage:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(5.0)
    try:
        sock.connect(server)
        query_data = query.pack()
        sock.sendall(struct.pack('!H', len(query_data)) + query_data)
        length_data = b''
        while len(length_data) < 2:
            chunk = sock.recv(2 - len(length_data))
            if not chunk:
                raise Exception('Connection closed')
            length_data += chunk
        length = struct.unpack('!H', length_data)[0]
        response = b''
        while len(response) < length:
            chunk = sock.recv(length - len(response))
            if not chunk:
                raise Exception('Connection closed')
            response += chunk
        return DNSMessage.unpack(response)
    finally:
        sock.close()


def send_query(query: DNSMessage, server: Tuple[str, int]) -> DNSMessage:
    response = send_query_udp(query, server)
    if response.header.tc:
        response = send_query_tcp(query, server)
    return response


def get_qtype(qtype_str: str) -> int:
    qtype_str = qtype_str.upper()
    for num, name in QTYPE_NAMES.items():
        if name == qtype_str:
            return num
    raise ValueError(f'Unknown query type: {qtype_str}')


def cmd_query(args):
    qname = args.qname
    qtype = get_qtype(args.qtype)
    query = build_query(qname, qtype)
    server = (args.server, args.port)
    print(f'Querying {qname} ({QTYPE_NAMES[qtype]}) via {args.server}:{args.port}...\n')
    response = send_query(query, server)
    print(response)
    if response.header.rcode != 0:
        print(f'\nError: RCODE = {response.header.rcode}')
        sys.exit(1)


class CacheEntry:
    def __init__(self, response: DNSMessage, timestamp: float):
        self.response = response
        self.timestamp = timestamp
        self.min_ttl = min((rec.ttl for rec in response.answers), default=300)

    def is_expired(self, now: float) -> bool:
        return (now - self.timestamp) >= self.min_ttl

    def get_remaining_ttl(self, now: float) -> int:
        return max(0, int(self.min_ttl - (now - self.timestamp)))


class DNSCache:
    def __init__(self):
        self.cache: Dict[Tuple[str, int, int], CacheEntry] = {}
        self.lock = threading.Lock()
        self._start_cleanup_thread()

    def _start_cleanup_thread(self):
        def cleanup_loop():
            while True:
                time.sleep(60)
                with self.lock:
                    self._cleanup_expired()
        cleanup_thread = threading.Thread(target=cleanup_loop, daemon=True)
        cleanup_thread.start()

    def get(self, key: Tuple[str, int, int]) -> Optional[DNSMessage]:
        with self.lock:
            entry = self.cache.get(key)
            if entry is None:
                return None
            now = time.time()
            if entry.is_expired(now):
                del self.cache[key]
                return None
            response = DNSMessage.unpack(DNSMessage().pack() + b'')
            response.header = entry.response.header
            response.questions = entry.response.questions
            remaining = entry.get_remaining_ttl(now)
            response.answers = []
            for rec in entry.response.answers:
                new_rec = DNSRecord()
                new_rec.__dict__.update(rec.__dict__)
                new_rec.ttl = remaining
                response.answers.append(new_rec)
            response.authority = entry.response.authority
            response.additional = entry.response.additional
            return response

    def put(self, key: Tuple[str, int, int], response: DNSMessage):
        with self.lock:
            self.cache[key] = CacheEntry(response, time.time())

    def _cleanup_expired(self):
        now = time.time()
        expired_keys = [k for k, v in self.cache.items() if v.is_expired(now)]
        for k in expired_keys:
            del self.cache[k]

    def size(self) -> int:
        with self.lock:
            return len(self.cache)


class Statistics:
    def __init__(self):
        self.total_queries = 0
        self.hits = 0
        self.domain_counts: Dict[str, int] = collections.defaultdict(int)
        self.lock = threading.Lock()

    def record_query(self, domain: str, cache_hit: bool):
        with self.lock:
            self.total_queries += 1
            if cache_hit:
                self.hits += 1
            self.domain_counts[domain] += 1

    def get_stats(self) -> Tuple[int, float, List[Tuple[str, int]]]:
        with self.lock:
            hit_rate = (self.hits / self.total_queries * 100) if self.total_queries > 0 else 0.0
            top10 = sorted(self.domain_counts.items(), key=lambda x: x[1], reverse=True)[:10]
            return self.total_queries, hit_rate, top10


def handle_udp_request(data: bytes, addr: Tuple[str, int], sock: socket.socket,
                       cache: DNSCache, stats: Statistics, upstream: Tuple[str, int]):
    try:
        request = DNSMessage.unpack(data)
        if not request.questions:
            return
        q = request.questions[0]
        key = q.get_key()
        domain = q.qname.lower()
        cached = cache.get(key)
        if cached:
            cached.header.id = request.header.id
            sock.sendto(cached.pack(), addr)
            stats.record_query(domain, True)
            return
        response = send_query(request, upstream)
        if response.header.rcode == 0 and response.answers:
            cache.put(key, response)
        sock.sendto(response.pack(), addr)
        stats.record_query(domain, False)
    except Exception as e:
        pass


def handle_tcp_request(conn: socket.socket, addr: Tuple[str, int],
                       cache: DNSCache, stats: Statistics, upstream: Tuple[str, int]):
    try:
        length_data = b''
        while len(length_data) < 2:
            chunk = conn.recv(2 - len(length_data))
            if not chunk:
                return
            length_data += chunk
        length = struct.unpack('!H', length_data)[0]
        data = b''
        while len(data) < length:
            chunk = conn.recv(length - len(data))
            if not chunk:
                return
            data += chunk
        request = DNSMessage.unpack(data)
        if not request.questions:
            return
        q = request.questions[0]
        key = q.get_key()
        domain = q.qname.lower()
        cached = cache.get(key)
        if cached:
            cached.header.id = request.header.id
            response_data = cached.pack()
            conn.sendall(struct.pack('!H', len(response_data)) + response_data)
            stats.record_query(domain, True)
            return
        response = send_query(request, upstream)
        if response.header.rcode == 0 and response.answers:
            cache.put(key, response)
        response_data = response.pack()
        conn.sendall(struct.pack('!H', len(response_data)) + response_data)
        stats.record_query(domain, False)
    except Exception as e:
        pass
    finally:
        conn.close()


def stats_printer(stats: Statistics, cache: DNSCache, stop_event: threading.Event):
    while not stop_event.is_set():
        time.sleep(10)
        total, hit_rate, top10 = stats.get_stats()
        print(f'\n=== Statistics ===')
        print(f'Total queries: {total}')
        print(f'Cache hit rate: {hit_rate:.2f}%')
        print(f'Cache size: {cache.size()} entries')
        if top10:
            print('Top 10 domains:')
            for i, (domain, count) in enumerate(top10, 1):
                print(f'  {i}. {domain}: {count}')


def cmd_proxy(args):
    cache = DNSCache()
    stats = Statistics()
    upstream = (args.upstream, args.upstream_port)
    bind_addr = args.bind
    bind_port = args.port
    stop_event = threading.Event()
    print(f'Starting DNS proxy server on {bind_addr}:{bind_port}')
    print(f'Upstream DNS: {upstream[0]}:{upstream[1]}')
    udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    udp_sock.bind((bind_addr, bind_port))
    tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp_sock.bind((bind_addr, bind_port))
    tcp_sock.listen(5)
    def udp_server():
        while True:
            data, addr = udp_sock.recvfrom(UDP_BUFFER_SIZE)
            t = threading.Thread(target=handle_udp_request,
                               args=(data, addr, udp_sock, cache, stats, upstream),
                               daemon=True)
            t.start()
    def tcp_server():
        while True:
            conn, addr = tcp_sock.accept()
            t = threading.Thread(target=handle_tcp_request,
                               args=(conn, addr, cache, stats, upstream),
                               daemon=True)
            t.start()
    udp_thread = threading.Thread(target=udp_server, daemon=True)
    tcp_thread = threading.Thread(target=tcp_server, daemon=True)
    stats_thread = threading.Thread(target=stats_printer, args=(stats, cache, stop_event), daemon=True)
    udp_thread.start()
    tcp_thread.start()
    stats_thread.start()
    print('Server running... Press Ctrl+C to stop')
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print('\nStopping server...')
        stop_event.set()
        udp_sock.close()
        tcp_sock.close()
        total, hit_rate, top10 = stats.get_stats()
        print(f'\nFinal Statistics:')
        print(f'Total queries: {total}')
        print(f'Cache hit rate: {hit_rate:.2f}%')


def main():
    parser = argparse.ArgumentParser(description='DNS Query Tool and Cache Proxy Server')
    subparsers = parser.add_subparsers(dest='command', required=True)
    query_parser = subparsers.add_parser('query', help='Send DNS query')
    query_parser.add_argument('qname', help='Domain name to query')
    query_parser.add_argument('qtype', nargs='?', default='A', help='Query type (A, AAAA, MX, CNAME, TXT, NS)')
    query_parser.add_argument('--server', default='8.8.8.8', help='DNS server')
    query_parser.add_argument('--port', type=int, default=53, help='DNS port')
    proxy_parser = subparsers.add_parser('proxy', help='Start DNS proxy server')
    proxy_parser.add_argument('--bind', default='0.0.0.0', help='Bind address')
    proxy_parser.add_argument('--port', type=int, default=53, help='Bind port')
    proxy_parser.add_argument('--upstream', default='8.8.8.8', help='Upstream DNS server')
    proxy_parser.add_argument('--upstream-port', type=int, default=53, help='Upstream DNS port')
    args = parser.parse_args()
    if args.command == 'query':
        cmd_query(args)
    elif args.command == 'proxy':
        cmd_proxy(args)


if __name__ == '__main__':
    main()
