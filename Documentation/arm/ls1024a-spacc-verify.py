#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""Data and concurrency check for the ls1024a-spacc CTR driver through AF_ALG,
against OpenSSL's software AES-CTR.

Run on the board as root:
  python3 ls1024a-spacc-verify.py [rounds]
  python3 ls1024a-spacc-verify.py 5 --stress-threads 8 --stress-seconds 30

Each case sends one request of a given size and reads the result into a set of
user buffers.  The buffer layout decides how the destination scatterlist looks
to the driver:
  whole   one buffer          -> page-sized entries, the common case
  frag    many small buffers  -> more entries than one DDT holds, so the driver
                                 has to cut the request by entry count
  tiny    64-byte buffers     -> one DDT covers less than the engine threshold,
                                 so the driver finishes in software

Cases mix sizes on ONE socket on purpose (small request, then large), which
also checks that a synchronously completed request does not disturb the next
asynchronous one.  Needs the afalg-capable kernel modules (algif_skcipher) and
the openssl command.
"""
import argparse
import os
import socket
import subprocess
import sys
import threading
import time

KEYS = {
    128: bytes(range(16)),
    192: bytes(range(24)),
    256: bytes(range(32)),
}
IV = bytes(range(16, 32))
# IV with 16-bit counter near rollover (0xfffe) to exercise counter wrap split
IV_WRAP = bytes(range(16, 30)) + b'\xff\xfe'

SYSCTLS = ('/proc/sys/net/core/wmem_default', '/proc/sys/net/core/rmem_default')

# (label, request bytes, destination buffer size; 0 = one buffer, iv)
CASES = [
    ('small  4K whole', 4096, 0, IV),
    ('large 256K whole', 262144, 0, IV),
    ('small  1K whole', 1024, 0, IV),
    ('16K whole', 16384, 0, IV),
    ('132K whole (128K + 4K tail)', 135168, 0, IV),
    ('1M whole (16 chunks)', 1048576, 0, IV),
    ('256K frag 256', 262144, 256, IV),
    ('256K frag 1008', 262144, 1008, IV),
    ('64K tiny 64', 65536, 64, IV),
    ('64K 16-bit CTR wrap', 65536, 0, IV_WRAP),
    ('512K frag 512', 524288, 512, IV),
]


def reference(bits, data, decrypt, iv=IV):
    cmd = [
        'openssl', 'enc', '-aes-%d-ctr' % bits,
        '-K', KEYS[bits].hex(), '-iv', iv.hex(),
    ]
    if decrypt:
        cmd.append('-d')
    return subprocess.run(cmd, input=data, stdout=subprocess.PIPE, check=True).stdout


def run(op, data, bufsize, decrypt, iv=IV):
    """One request on the operation socket; returns the output bytes."""
    n = len(data)
    if bufsize:
        bufs = [bytearray(min(bufsize, n - o)) for o in range(0, n, bufsize)]
    else:
        bufs = [bytearray(n)]

    sent = op.sendmsg_afalg(
        [data],
        op=socket.ALG_OP_DECRYPT if decrypt else socket.ALG_OP_ENCRYPT,
        iv=iv,
    )
    if sent != n:
        raise RuntimeError('short send %d of %d (socket buffer too small?)' % (sent, n))

    got = 0
    views = [memoryview(b) for b in bufs]
    while got < n:
        # recvmsg takes at most 1024 buffers per call
        r = op.recvmsg_into(views[:1024])[0]
        if r <= 0:
            raise RuntimeError('recvmsg returned %d after %d of %d bytes' % (r, got, n))
        got += r
        while r:
            if r >= len(views[0]):
                r -= len(views[0])
                views.pop(0)
            else:
                views[0] = views[0][r:]
                r = 0

    return b''.join(bytes(b) for b in bufs)


def stress_worker(tid, bits, duration, stop_evt, errors):
    """Hammer the 15-slot HW ring concurrently with independent keys/IVs."""
    key = os.urandom(bits // 8)
    sizes = (8192, 16384, 65520, 131072, 262144)
    alg = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
    alg.bind(('skcipher', 'ctr(aes)'))
    alg.setsockopt(socket.SOL_ALG, socket.ALG_SET_KEY, key)
    op, _ = alg.accept()

    deadline = time.monotonic() + duration
    i = 0
    try:
        while not stop_evt.is_set() and time.monotonic() < deadline:
            n = sizes[(tid + i) % len(sizes)]
            iv = os.urandom(16)
            plain = os.urandom(n)
            decrypt = bool(i & 1)
            try:
                ct = run(op, plain, 0, False, iv)
                pt = run(op, ct, 0, True, iv)
                if pt != plain:
                    errors.append('thread %d iter %d: roundtrip mismatch (%d bytes)' % (tid, i, n))
                    stop_evt.set()
                    break
                # Periodically verify against OpenSSL reference
                if i % 8 == 0:
                    cmd = [
                        'openssl', 'enc', '-aes-%d-ctr' % bits,
                        '-K', key.hex(), '-iv', iv.hex(),
                    ]
                    want = subprocess.run(cmd, input=plain, stdout=subprocess.PIPE, check=True).stdout
                    if ct != want:
                        errors.append('thread %d iter %d: OpenSSL mismatch (%d bytes)' % (tid, i, n))
                        stop_evt.set()
                        break
            except (OSError, RuntimeError) as e:
                errors.append('thread %d iter %d: %s' % (tid, i, e))
                stop_evt.set()
                break
            i += 1
    finally:
        op.close()
        alg.close()


def main():
    parser = argparse.ArgumentParser(description='Verify ls1024a-spacc ctr(aes) via AF_ALG')
    parser.add_argument('rounds', nargs='?', type=int, default=5,
                        help='verification rounds (default: 5)')
    parser.add_argument('--stress-threads', type=int, default=0,
                        help='parallel AF_ALG threads to stress the 15-slot ring')
    parser.add_argument('--stress-seconds', type=int, default=15,
                        help='duration of parallel stress run in seconds (default: 15)')
    args = parser.parse_args()

    with open('/proc/crypto') as f:
        crypto_txt = f.read()
        if 'ctr-aes-ls1024a-spacc' not in crypto_txt:
            sys.exit('SPACC CTR driver not loaded: modprobe ls1024a-spacc')

    old = []
    for p in SYSCTLS:
        with open(p) as f:
            old.append(f.read())
        with open(p, 'w') as f:
            f.write('4194304')

    bad = 0
    try:
        for bits in (128, 192, 256):
            alg = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET, 0)
            alg.bind(('skcipher', 'ctr(aes)'))
            alg.setsockopt(socket.SOL_ALG, socket.ALG_SET_KEY, KEYS[bits])
            op, _ = alg.accept()
            for rnd in range(args.rounds):
                for label, n, bufsize, iv in CASES:
                    plain = os.urandom(n)
                    for decrypt in (False, True):
                        src = reference(bits, plain, False, iv) if decrypt else plain
                        want = plain if decrypt else reference(bits, plain, False, iv)
                        what = 'AES-%d-CTR %s %s' % (bits, 'dec' if decrypt else 'enc', label)
                        try:
                            out = run(op, src, bufsize, decrypt, iv)
                        except (OSError, RuntimeError) as e:
                            print('FAIL  %-48s %s' % (what, e))
                            bad += 1
                            op.close()
                            op, _ = alg.accept()
                            continue
                        if out != want:
                            first = next(i for i in range(n) if out[i] != want[i])
                            print('FAIL  %-48s data differs from byte %d' % (what, first))
                            bad += 1
                        elif rnd == 0:
                            print('ok    %s' % what)
            op.close()
            alg.close()

        total = args.rounds * len(CASES) * len(KEYS) * 2
        print('%d of %d checks failed' % (bad, total) if bad else 'ALL %d CHECKS PASSED' % total)

        if args.stress_threads > 0 and bad == 0:
            print('Running %d parallel AF_ALG threads for %ds...' %
                  (args.stress_threads, args.stress_seconds))
            stop_evt = threading.Event()
            errors = []
            threads = [
                threading.Thread(
                    target=stress_worker,
                    args=(t, (128, 192, 256)[t % 3], args.stress_seconds, stop_evt, errors),
                )
                for t in range(args.stress_threads)
            ]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            if errors:
                for err in errors:
                    print('STRESS FAIL:', err)
                bad += len(errors)
            else:
                print('PARALLEL STRESS PASSED (%d threads, %ds)' %
                      (args.stress_threads, args.stress_seconds))
    finally:
        for p, v in zip(SYSCTLS, old):
            with open(p, 'w') as f:
                f.write(v)

    sys.exit(1 if bad else 0)


if __name__ == '__main__':
    main()
