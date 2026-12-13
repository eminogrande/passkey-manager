"""One ephemeral NIP-01 event. Run only for local synthetic interoperability tests."""
import base64, hashlib, json, os, socket, ssl, struct, sys
def read_frame(f):
    first, size = f.read(2)
    assert first == 129 and (size & 128)
    size &= 127
    if size in (126, 127):
        size = int.from_bytes(f.read(2 if size==126 else 8),'big')
    assert size <= 2**21
    mask = f.read(4)
    return json.loads(bytes(b ^ mask[i%4] for i,b in enumerate(f.read(size))))
def send(conn, content):
    payload=json.dumps(content,separators=(',',':')).encode()
    assert len(payload) < 65536
    conn.sendall(b'\x81'+(bytes([len(payload)]) if len(payload)<126 else b'\x7e'+struct.pack('!H',len(payload)))+payload)
mode = sys.argv[3:]
assert mode in ([], ['--android-event'])
if mode:
    from pathlib import Path
    event = json.loads((Path(__file__).parent / 'demo/android-public-event.json').read_text())
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(sys.argv[1],sys.argv[2])
with socket.socket() as server:
    server.bind(('127.0.0.1',0))
    server.listen()
    server.settimeout(100)
    print(server.getsockname()[1],flush=True)
    for verb in (('REQ',) if mode else ('EVENT','REQ')):
        with ctx.wrap_socket(server.accept()[0],server_side=True) as conn:
            conn.settimeout(40)
            f=conn.makefile('rb')
            assert f.readline()==b'GET /demo HTTP/1.1\r\n'
            headers={}
            for line in iter(f.readline,b'\r\n'):
                name,value=line.split(b':',1)
                headers[name.lower()]=value.strip()
            accept=base64.b64encode(hashlib.sha1(headers[b'sec-websocket-key']+b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest())
            conn.sendall(b'HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: '+accept+b'\r\n\r\n')
            req=read_frame(f)
            assert req[0]==verb
            if verb=='EVENT':
                event=req[1]
                assert event['kind']==30078 and event['tags']==[['d','pm/pkv/v1']]
                raw=base64.b64decode(event['content'],validate=True)
                assert raw.startswith(b'PMV1') and b'filekey.app' not in raw
                wire=json.dumps([0]+[event[k] for k in ['pubkey','created_at','kind','tags','content']],separators=(',',':')).encode()
                assert hashlib.sha256(wire).hexdigest()==event['id']
                send(conn,['OK',event['id'],True,''])
            else:
                assert req[2]['authors']==[event['pubkey']]
                send(conn,['EVENT',req[1],event])
                send(conn,['EOSE',req[1]])
            f.close()
    print('PASS  Android fixture served via loopback TLS' if mode else 'PASS  one encrypted event stored and retrieved via loopback TLS')
